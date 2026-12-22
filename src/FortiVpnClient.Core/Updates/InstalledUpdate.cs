using System.Globalization;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Text;
using FortiVpnClient.Core.Ipc;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Security;

namespace FortiVpnClient.Core.Updates;

// Demande de mise à jour reçue par le service : acceptée, ou la raison du refus
public enum UpdateRequestDecision { Allowed, Busy, TooSoon, OtherUsersConnected, UnknownCaller }

// Arguments de l'assistant de mise à jour (FortiVpnClient.Service.exe --apply-update …), déjà validés
public sealed record ApplyArguments(string FilesDirectory, string InstallDirectory, int ServicePid, Version Version);

public enum UpdateOutcome { Pending, Succeeded, Failed }

// Résultat écrit par l'assistant et lu par le service au redémarrage (ou par l'ancien service s'il tourne encore)
public sealed record UpdateResult(UpdateOutcome Outcome, Version Version, string Message);

// Journal de l'assistant : lignes de texte et résultat final
public interface IUpdateJournal
{
    void Log(string line);
    void WriteResult(UpdateResult result);
}

// Mise à jour de la version installée (service Windows) depuis l'application :
//  1. l'application (sans droits) envoie InstallUpdate par le pipe ; le service (compte Système) relit lui-même la
//     dernière publication GitHub (jamais une version ni un lien venus de l'application) et ne continue que si elle
//     est plus récente que la sienne ;
//  2. le service télécharge le zip de la version installable et SHA256SUMS.txt dans un dossier temporaire réservé à
//     Système et aux Administrateurs, vérifie la signature de SHA256SUMS.txt (SHA256SUMS.txt.sig) puis l'empreinte, décompresse (noms sûrs, tailles plafonnées), vérifie la
//     version des deux programmes et la signature de wintun.dll (UpdateInstaller, UpdatePackage.Installer) ;
//  3. il coupe proprement toutes les connexions (routes et DNS rétablis), puis lance l'assistant : une COPIE de son
//     propre programme (Program Files, modifiable par les administrateurs seulement) placée dans ce dossier protégé,
//     avec « --apply-update <fichiers> <dossier d'installation> <pid du service> <version> » ;
//  4. l'assistant (Système) arrête le service, remplace les fichiers par renommage (UpdateApplier), redémarre le
//     service et vérifie qu'il reste démarré ; sinon il remet l'ancienne version et la redémarre ;
//  5. il écrit son journal et son résultat dans %ProgramData%\FortiVpnClient (dossier protégé par install.ps1) ;
//     le service redémarré envoie le résultat aux applications, qui se sont relancées entre-temps.
// Autorisation : tout utilisateur de l'application installée peut la demander (elle n'installe que la version
// officielle, vérifiée et plus récente), mais pas s'il couperait les connexions d'un autre compte, une seule à la fois,
// et pas plus d'une fois toutes les 2 minutes (sauf administrateur élevé).
public static class InstalledUpdate
{
    public const string ServiceName = "FortiVpnClientService";
    public const string ApplyArgument = "--apply-update";
    public const string HelperFolder = "helper";
    public const string FilesFolder = "files";
    public const string LogFileName = "update.log";
    public const string ResultFileName = "update-result.txt";
    internal const long MaxLogBytes = 512 * 1024;
    private const int MaxMessageChars = 600;

    public static readonly TimeSpan RequestInterval = TimeSpan.FromMinutes(2);
    public static readonly TimeSpan ResultLifetime = TimeSpan.FromMinutes(10);

    // ------------------------------------------------------------------ autorisation (fonction pure, testée)

    // isAdmin / callerId : compte de l'application qui demande (lu par le système, IpcConnection).
    // activeSessionStarters : compte qui a lancé chaque connexion active (null = inconnu).
    public static UpdateRequestDecision Authorize(bool isAdmin, string callerId, IEnumerable<string?> activeSessionStarters,
        bool updateRunning, DateTime? lastRequestUtc, DateTime nowUtc)
    {
        if (updateRunning) return UpdateRequestDecision.Busy;
        if (isAdmin) return UpdateRequestDecision.Allowed;
        if (string.IsNullOrEmpty(callerId) || callerId == IpcConnection.UnknownCaller) return UpdateRequestDecision.UnknownCaller;
        // Couper les connexions d'un autre compte : réservé aux administrateurs
        if (activeSessionStarters.Any(s => s is null || !string.Equals(s, callerId, StringComparison.Ordinal)))
            return UpdateRequestDecision.OtherUsersConnected;
        if (lastRequestUtc is { } last && nowUtc - last < RequestInterval && nowUtc >= last)
            return UpdateRequestDecision.TooSoon;
        return UpdateRequestDecision.Allowed;
    }

    public static string RefusalMessage(UpdateRequestDecision d) => d switch
    {
        UpdateRequestDecision.Busy => Loc.T("une mise à jour est déjà en cours", "an update is already in progress"),
        UpdateRequestDecision.TooSoon => Loc.T("une mise à jour vient d'être demandée : réessaie dans deux minutes",
                                               "an update was just requested: try again in two minutes"),
        UpdateRequestDecision.OtherUsersConnected => Loc.T(
            "des connexions VPN d'un autre utilisateur de l'ordinateur sont actives : seul un administrateur peut lancer la mise à jour maintenant",
            "VPN connections of another user of this computer are active: only an administrator can start the update now"),
        UpdateRequestDecision.UnknownCaller => Loc.T("compte de l'application inconnu", "unknown application account"),
        _ => ""
    };

    // ------------------------------------------------------------------ arguments de l'assistant

    public static IReadOnlyList<string> BuildApplyArguments(string filesDir, string installDir, int servicePid, Version version) =>
        new[] { ApplyArgument, filesDir, installDir, servicePid.ToString(CultureInfo.InvariantCulture), version.ToString(3) };

    // Arguments reçus par l'assistant (helperExePath : son propre programme). Exigences :
    //  - « --apply-update <fichiers> <installation> <pid> <version> », rien d'autre ;
    //  - chemins absolus locaux, déjà normalisés (pas de « .. », pas de chemin réseau, pas de flux « : ») ;
    //  - les fichiers viennent du dossier « files » voisin du dossier « helper » de l'assistant : le même dossier
    //    temporaire protégé, jamais un autre endroit ;
    //  - le dossier d'installation n'est pas dans ce dossier temporaire ; pid > 0 ; version « x.y.z ».
    public static ApplyArguments? ParseApplyArguments(IReadOnlyList<string> args, string helperExePath, out string error)
    {
        error = "";
        if (args.Count != 5 || args[0] != ApplyArgument)
            return Fail(out error, Loc.T("arguments attendus : --apply-update <fichiers> <installation> <pid> <version>",
                                         "expected arguments: --apply-update <files> <installation> <pid> <version>"));
        string files = args[1], install = args[2];
        if (!IsCleanAbsolutePath(files) || !IsCleanAbsolutePath(install) || !IsCleanAbsolutePath(helperExePath))
            return Fail(out error, Loc.T("chemin refusé (absolu, local et normalisé exigé)", "path refused (absolute, local and normalized required)"));

        string? helperDir = Path.GetDirectoryName(helperExePath);
        string? staging = helperDir is null ? null : Path.GetDirectoryName(helperDir);
        if (helperDir is null || staging is null
            || !string.Equals(Path.GetFileName(helperDir), HelperFolder, StringComparison.OrdinalIgnoreCase)
            || !PathEquals(files, Path.Combine(staging, FilesFolder)))
            return Fail(out error, Loc.T("les fichiers doivent venir du dossier temporaire de l'assistant",
                                         "the files must come from the helper's temporary folder"));
        if (IsSameOrInside(install, staging) || IsSameOrInside(staging, install))
            return Fail(out error, Loc.T("dossier d'installation refusé", "installation folder refused"));

        if (!int.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out int pid) || pid <= 0)
            return Fail(out error, Loc.T("numéro de processus invalide", "invalid process id"));
        if (args[4].StartsWith('v') || UpdateChecker.ParseTag(args[4]) is not { } version)
            return Fail(out error, Loc.T("version invalide", "invalid version"));

        return new ApplyArguments(TrimSeparator(files), TrimSeparator(install), pid, version);

        static ApplyArguments? Fail(out string error, string message)
        {
            error = message;
            return null;
        }
    }

    // Chemin Windows absolu sur un lecteur local (« C:\… »), sans « . » / « .. », sans « : » après le lecteur,
    // sans séparateur doublé, identique à sa forme normalisée
    public static bool IsCleanAbsolutePath(string? path)
    {
        if (string.IsNullOrEmpty(path) || path.Length < 3 || path.Length > 260) return false;
        if (!char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\') return false;
        if (path.IndexOf(':', 2) >= 0 || path.Contains('/') || path.Contains("\\\\", StringComparison.Ordinal)) return false;
        if (path.Any(c => char.IsControl(c) || c is '"' or '<' or '>' or '|' or '?' or '*')) return false;
        foreach (string part in path[3..].Split('\\'))
            if (part is "." or ".." || (part.Length > 0 && (part.EndsWith('.') || part.EndsWith(' ')))) return false;
        try
        {
            return string.Equals(TrimSeparator(Path.GetFullPath(path)), TrimSeparator(path), StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return false; }
    }

    public static bool PathEquals(string a, string b) =>
        string.Equals(TrimSeparator(a), TrimSeparator(b), StringComparison.OrdinalIgnoreCase);

    private static bool IsSameOrInside(string path, string folder)
    {
        string p = path.TrimEnd('\\') + "\\", f = folder.TrimEnd('\\') + "\\";
        return p.StartsWith(f, StringComparison.OrdinalIgnoreCase);
    }

    private static string TrimSeparator(string p) => p.Length > 3 ? p.TrimEnd('\\') : p;

    // ------------------------------------------------------------------ fichier de résultat

    public static string FormatResult(UpdateResult r) =>
        $"{r.Outcome}\n{r.Version.ToString(3)}\n{OneLine(r.Message)}\n";

    // null : contenu illisible
    public static UpdateResult? ParseResult(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > 4096) return null;
        string[] lines = text.Replace("\r", "").Split('\n');
        if (lines.Length < 2) return null;
        if (!Enum.TryParse<UpdateOutcome>(lines[0], ignoreCase: false, out var outcome) || !Enum.IsDefined(outcome)
            || lines[0] != outcome.ToString())
            return null;
        if (UpdateChecker.ParseTag(lines[1]) is not { } version || lines[1].StartsWith('v')) return null;
        return new UpdateResult(outcome, version, lines.Length > 2 ? OneLine(lines[2]) : "");
    }

    // Message sur une ligne, sans caractères de contrôle, de longueur bornée
    public static string OneLine(string? message)
    {
        if (string.IsNullOrEmpty(message)) return "";
        var sb = new StringBuilder();
        foreach (char c in message)
        {
            sb.Append(char.IsControl(c) ? ' ' : c);
            if (sb.Length >= MaxMessageChars) break;
        }
        return sb.ToString().Trim();
    }

    // ------------------------------------------------------------------ dossier des données de la machine

    // %ProgramData%\FortiVpnClient : créé et protégé par install.ps1 (Système et Administrateurs seulement)
    public static string DataDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FortiVpnClient");

    // Dossier où le service prépare une mise à jour : %ProgramData%\FortiVpnClient s'il est sûr (aucun utilisateur ne
    // peut y créer de dossier ni de lien ; le nettoyage au démarrage y est sans risque). Sinon null : dossier
    // temporaire du service (C:\Windows\Temp ou SystemTemp), où seuls les dossiers protégés sont nettoyés.
    [SupportedOSPlatform("windows")]
    public static string? ServiceStagingRoot() => IsTrustedDataDirectory(DataDirectory) ? DataDirectory : null;

    // Dossier utilisable seulement s'il est sûr : pas un lien, propriétaire et droits Système / Administrateurs,
    // droits non hérités. Sinon rien n'y est écrit ni lu (le journal est alors perdu, la mise à jour continue).
    [SupportedOSPlatform("windows")]
    public static bool IsTrustedDataDirectory(string dir)
    {
        try
        {
            var info = new DirectoryInfo(dir);
            if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0 || info.LinkTarget is not null) return false;
            return ServerPinStore.IsTrustedSecurity(info.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access),
                requireProtected: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { return false; }
    }
}

// Journal et résultat dans %ProgramData%\FortiVpnClient (si ce dossier est sûr). Jamais d'exception.
[SupportedOSPlatform("windows")]
public sealed class FileUpdateJournal : IUpdateJournal
{
    private readonly string _dir;
    private readonly Action<string>? _echo;
    private readonly object _lock = new();

    public FileUpdateJournal(string? directory = null, Action<string>? echo = null)
    {
        _dir = directory ?? InstalledUpdate.DataDirectory;
        _echo = echo;
    }

    private string LogPath => Path.Combine(_dir, InstalledUpdate.LogFileName);
    private string ResultPath => Path.Combine(_dir, InstalledUpdate.ResultFileName);

    public void Log(string line)
    {
        string text = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss}  [{Environment.ProcessId}]  {InstalledUpdate.OneLine(line)}";
        _echo?.Invoke(text);
        lock (_lock)
        {
            try
            {
                if (!InstalledUpdate.IsTrustedDataDirectory(_dir)) return;
                var info = new FileInfo(LogPath);
                if (info.Exists && info.Length > InstalledUpdate.MaxLogBytes)
                    File.Move(LogPath, LogPath + ".1", overwrite: true);
                using var fs = new FileStream(LogPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                byte[] bytes = Encoding.UTF8.GetBytes(text + Environment.NewLine);
                fs.Write(bytes);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    public void WriteResult(UpdateResult result)
    {
        try
        {
            if (!InstalledUpdate.IsTrustedDataDirectory(_dir)) return;
            string tmp = ResultPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllText(tmp, InstalledUpdate.FormatResult(result), new UTF8Encoding(false));
            File.Move(tmp, ResultPath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    // Résultat laissé par l'assistant (null : aucun, ou illisible)
    public UpdateResult? ReadResult()
    {
        try
        {
            if (!InstalledUpdate.IsTrustedDataDirectory(_dir)) return null;
            var info = new FileInfo(ResultPath);
            if (!info.Exists || info.Length > 4096) return null;
            return InstalledUpdate.ParseResult(File.ReadAllText(ResultPath));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    public void DeleteResult()
    {
        try { File.Delete(ResultPath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
