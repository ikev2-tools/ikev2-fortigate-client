using System.Diagnostics;
using System.IO.Compression;
using System.Net.Http.Headers;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Tunnel;

namespace FortiVpnClient.Core.Updates;

// Fichier attaché à une publication GitHub (nom, lien de téléchargement, taille annoncée)
public sealed record ReleaseAsset(string Name, string Url, long Size);

public enum UpdateStage { Downloading, Verifying, Extracting, Installing }

public sealed record UpdateProgress(UpdateStage Stage, long Done, long Total);

// Échec de la mise à jour : message FR/EN prêt à afficher
public sealed class UpdateInstallException(string message, Exception? inner = null) : Exception(message, inner);

// Mise à jour téléchargée, vérifiée et décompressée dans un dossier temporaire, prête à être installée
public sealed class PreparedUpdate : IDisposable
{
    internal PreparedUpdate(Version version, string stagingDirectory, string filesDirectory, IReadOnlyList<string> files)
    {
        Version = version;
        StagingDirectory = stagingDirectory;
        FilesDirectory = filesDirectory;
        Files = files;
    }

    public Version Version { get; }
    public string StagingDirectory { get; }
    public string FilesDirectory { get; }
    public IReadOnlyList<string> Files { get; }

    // Supprime le dossier temporaire
    public void Dispose() => UpdateInstaller.TryDeleteDirectory(StagingDirectory);
}

// Installation d'une nouvelle version portable (Windows) depuis la publication GitHub :
//  1. téléchargement HTTPS du zip portable et de SHA256SUMS.txt, uniquement depuis ce dépôt sur github.com
//     (redirections suivies à la main, seulement vers github.com et *.githubusercontent.com en https), tailles plafonnées ;
//  2. empreinte SHA-256 du zip comparée à la ligne de SHA256SUMS.txt pour ce nom exact ;
//  3. décompression dans un dossier temporaire réservé aux administrateurs : archive plate, noms de fichiers simples
//     uniquement (aucun chemin, aucun « .. »), FortiVpnClient.exe obligatoire, version du programme vérifiée,
//     signature de wintun.dll vérifiée (WireGuard LLC) ;
//  4. remplacement par renommage dans le dossier de l'application : chaque fichier existant devient « <nom>.old »
//     (possible même pour l'exécutable en cours), le nouveau prend sa place ; en cas d'échec tout est remis en place.
// Les « .old » restants sont supprimés au démarrage suivant (CleanupLeftovers).
public static class UpdateInstaller
{
    public const string ExeName = "FortiVpnClient.exe";
    public const string SumsName = "SHA256SUMS.txt";
    public const long MaxPackageBytes = 300L * 1024 * 1024;
    public const long MaxSumsBytes = 64 * 1024;
    public const long MaxExtractedBytes = 600L * 1024 * 1024;
    public const int MaxEntries = 64;
    private const int MaxRedirects = 5;
    private const string OldSuffix = ".old";
    private const string NewSuffix = ".new";
    private static readonly TimeSpan StallTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan TotalTimeout = TimeSpan.FromMinutes(20);

    private const string DownloadPrefix = UpdateChecker.RepoUrl + "/releases/download/";

    // Nom de fichier simple : lettres, chiffres, « . », « _ », « - » ; commence par une lettre ou un chiffre
    private static readonly Regex SafeName = new(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z", RegexOptions.CultureInvariant);
    private static readonly Regex SumsLine = new(@"^([0-9A-Fa-f]{64}) [ *](.+)\z", RegexOptions.CultureInvariant);

    private static readonly HashSet<string> ReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    // Nom exact de la version portable Windows dans une publication (voir release.ps1)
    public static string PortableAssetName(Version v) => $"FortiVpnClient-{v.ToString(3)}-windows-portable.zip";

    // Lien de téléchargement attendu pour un fichier de la publication « tag »
    public static string ExpectedDownloadUrl(string tag, string name) =>
        DownloadPrefix + Uri.EscapeDataString(tag) + "/" + Uri.EscapeDataString(name);

    // ------------------------------------------------------------------ analyse de la publication

    // Liste « assets » de la réponse de l'API GitHub ; les éléments mal formés sont ignorés
    internal static IReadOnlyList<ReleaseAsset> ParseAssets(JsonElement release)
    {
        var list = new List<ReleaseAsset>();
        if (!release.TryGetProperty("assets", out var assets) || assets.ValueKind != JsonValueKind.Array)
            return list;
        foreach (var a in assets.EnumerateArray())
        {
            if (a.ValueKind != JsonValueKind.Object) continue;
            if (!a.TryGetProperty("name", out var n) || n.ValueKind != JsonValueKind.String) continue;
            if (!a.TryGetProperty("browser_download_url", out var u) || u.ValueKind != JsonValueKind.String) continue;
            if (!a.TryGetProperty("size", out var s) || s.ValueKind != JsonValueKind.Number || !s.TryGetInt64(out long size)) continue;
            list.Add(new ReleaseAsset(n.GetString()!, u.GetString()!, size));
        }
        return list;
    }

    // Zip portable et SHA256SUMS.txt de la publication : noms exacts, liens exacts vers ce dépôt, tailles plausibles.
    // null si l'un des deux manque ou ne convient pas.
    public static (ReleaseAsset Package, ReleaseAsset Sums)? SelectAssets(UpdateInfo info)
    {
        if (info.Tag is null || info.Assets is null) return null;
        var package = Find(info, PortableAssetName(info.Latest), MaxPackageBytes);
        var sums = Find(info, SumsName, MaxSumsBytes);
        return package is null || sums is null ? null : (package, sums);

        static ReleaseAsset? Find(UpdateInfo info, string name, long max)
        {
            var matches = info.Assets!.Where(a => a.Name == name).ToList();
            if (matches.Count != 1) return null;
            var a = matches[0];
            if (a.Size <= 0 || a.Size > max) return null;
            if (a.Url != ExpectedDownloadUrl(info.Tag!, name) || !IsAllowedDownloadUrl(a.Url)) return null;
            return a;
        }
    }

    // Lien de départ d'un téléchargement : https://github.com/<ce dépôt>/releases/download/...
    public static bool IsAllowedDownloadUrl(string? url) =>
        url is not null
        && url.StartsWith(DownloadPrefix, StringComparison.Ordinal)
        && Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && uri.Host == "github.com"
        && uri.UserInfo.Length == 0
        && uri.IsDefaultPort
        && uri.Query.Length == 0
        && uri.Fragment.Length == 0;

    // Redirection acceptée : https, port par défaut, github.com ou un sous-domaine de githubusercontent.com
    public static bool IsAllowedRedirect(Uri? target)
    {
        if (target is null || !target.IsAbsoluteUri) return false;
        if (target.Scheme != Uri.UriSchemeHttps || target.UserInfo.Length != 0 || !target.IsDefaultPort) return false;
        string host = target.IdnHost;
        return string.Equals(host, "github.com", StringComparison.OrdinalIgnoreCase)
               || (host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase)
                   && host.Length > ".githubusercontent.com".Length);
    }

    // Empreinte (minuscules) indiquée pour ce nom exact dans SHA256SUMS.txt (« <sha256>  <nom> » ou « <sha256> *<nom> »).
    // null si absente, ou si plusieurs lignes donnent des empreintes différentes.
    public static string? FindHash(string sums, string fileName)
    {
        string? found = null;
        foreach (string raw in sums.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            var m = SumsLine.Match(line);
            if (!m.Success || m.Groups[2].Value != fileName) continue;
            string hash = m.Groups[1].Value.ToLowerInvariant();
            if (found is not null && found != hash) return null;
            found = hash;
        }
        return found;
    }

    // Nom d'élément d'archive accepté : fichier à la racine, nom simple (jamais de dossier, chemin, « .. », nom réservé)
    public static bool IsSafeEntryName(string? name)
    {
        if (name is null || !SafeName.IsMatch(name)) return false;
        if (name.Contains("..", StringComparison.Ordinal) || name.EndsWith('.')) return false;
        if (name.EndsWith(OldSuffix, StringComparison.OrdinalIgnoreCase) || name.EndsWith(NewSuffix, StringComparison.OrdinalIgnoreCase)) return false;
        string stem = name.Split('.')[0];
        return !ReservedNames.Contains(stem);
    }

    // ------------------------------------------------------------------ téléchargement

    // Téléchargement en flux vers « destination » : redirections vérifiées une à une, taille plafonnée (et égale à
    // celle annoncée si expectedSize > 0), délai d'inactivité, annulation. progress : octets reçus.
    internal static async Task DownloadAsync(HttpMessageInvoker http, string url, Stream destination, long expectedSize,
        long maxBytes, IProgress<long>? progress, CancellationToken cancel)
    {
        if (!IsAllowedDownloadUrl(url))
            throw new UpdateInstallException(Loc.T("adresse de téléchargement refusée", "download address refused"));

        var current = new Uri(url);
        for (int hop = 0; ; hop++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, current);
            request.Headers.UserAgent.Add(new ProductInfoHeaderValue("FortiVpnClient", UpdateChecker.CurrentVersion.ToString(3)));
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/octet-stream"));

            using var response = await http.SendAsync(request, cancel).ConfigureAwait(false);
            int code = (int)response.StatusCode;
            if (code is 301 or 302 or 303 or 307 or 308)
            {
                if (hop >= MaxRedirects)
                    throw new UpdateInstallException(Loc.T("trop de redirections", "too many redirects"));
                var location = response.Headers.Location
                    ?? throw new UpdateInstallException(Loc.T("redirection sans destination", "redirect without a target"));
                var next = location.IsAbsoluteUri ? location : new Uri(current, location);
                if (!IsAllowedRedirect(next))
                    throw new UpdateInstallException(Loc.T($"redirection refusée vers « {next.Scheme}://{next.Host} »",
                                                           $"redirect refused to \"{next.Scheme}://{next.Host}\""));
                current = next;
                continue;
            }
            if (!response.IsSuccessStatusCode)
                throw new UpdateInstallException(Loc.T($"réponse HTTP {code} du serveur", $"HTTP {code} response from the server"));

            if (response.Content.Headers.ContentLength is long announced
                && (announced > maxBytes || (expectedSize > 0 && announced != expectedSize)))
                throw new UpdateInstallException(Loc.T("taille du fichier inattendue", "unexpected file size"));

            await using var body = await response.Content.ReadAsStreamAsync(cancel).ConfigureAwait(false);
            using var stall = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            var buffer = new byte[81920];
            long total = 0;
            while (true)
            {
                stall.CancelAfter(StallTimeout);
                int n;
                try { n = await body.ReadAsync(buffer, stall.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
                {
                    throw new UpdateInstallException(Loc.T("le téléchargement ne progresse plus", "the download stalled"));
                }
                if (n == 0) break;
                total += n;
                if (total > maxBytes || (expectedSize > 0 && total > expectedSize))
                    throw new UpdateInstallException(Loc.T("fichier plus gros que prévu", "file larger than expected"));
                await destination.WriteAsync(buffer.AsMemory(0, n), cancel).ConfigureAwait(false);
                progress?.Report(total);
            }
            if (expectedSize > 0 && total != expectedSize)
                throw new UpdateInstallException(Loc.T("téléchargement incomplet", "incomplete download"));
            return;
        }
    }

    // ------------------------------------------------------------------ préparation (téléchargement + vérifications)

    // Télécharge, vérifie et décompresse la version portable. Rien n'est modifié dans le dossier de l'application.
    // Lève UpdateInstallException (message FR/EN) ou OperationCanceledException (annulation).
    public static async Task<PreparedUpdate> PrepareAsync(UpdateInfo info, IProgress<UpdateProgress>? progress, CancellationToken cancel)
    {
        if (!info.IsNewer)
            throw new UpdateInstallException(Loc.T("cette version n'est pas plus récente", "this version is not newer"));
        var (package, sums) = SelectAssets(info)
            ?? throw new UpdateInstallException(Loc.T(
                "la publication ne contient pas la version portable pour Windows ou son fichier d'empreintes (SHA256SUMS.txt)",
                "the release does not contain the Windows portable version or its checksum file (SHA256SUMS.txt)"));

        string staging = CreateStagingDirectory();
        try
        {
            using var total = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            total.CancelAfter(TotalTimeout);
            try
            {
                using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false };
                using var http = new HttpMessageInvoker(handler);

                // Empreintes publiées avec la version
                using var sumsBuffer = new MemoryStream();
                await DownloadAsync(http, sums.Url, sumsBuffer, sums.Size, MaxSumsBytes, null, total.Token).ConfigureAwait(false);
                string expected = FindHash(Encoding.UTF8.GetString(sumsBuffer.ToArray()), package.Name)
                    ?? throw new UpdateInstallException(Loc.T($"aucune empreinte pour {package.Name} dans {SumsName}",
                                                               $"no checksum for {package.Name} in {SumsName}"));

                // Zip portable (dossier réservé aux administrateurs : personne ne peut le modifier après vérification)
                string zipPath = Path.Combine(staging, "package.zip");
                progress?.Report(new UpdateProgress(UpdateStage.Downloading, 0, package.Size));
                await using (var file = new FileStream(zipPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    var bytes = new InlineProgress<long>(n => progress?.Report(new UpdateProgress(UpdateStage.Downloading, n, package.Size)));
                    await DownloadAsync(http, package.Url, file, package.Size, MaxPackageBytes, bytes, total.Token).ConfigureAwait(false);
                }

                progress?.Report(new UpdateProgress(UpdateStage.Verifying, 0, 0));
                string actual;
                await using (var file = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                    actual = Convert.ToHexString(await SHA256.HashDataAsync(file, total.Token).ConfigureAwait(false));
                if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
                    throw new UpdateInstallException(Loc.T("l'empreinte SHA-256 du fichier téléchargé ne correspond pas à celle publiée",
                                                           "the SHA-256 checksum of the downloaded file does not match the published one"));

                progress?.Report(new UpdateProgress(UpdateStage.Extracting, 0, 0));
                string filesDir = Path.Combine(staging, "files");
                Directory.CreateDirectory(filesDir);
                var files = ExtractFlat(zipPath, filesDir);
                VerifyExtracted(filesDir, info.Latest);
                return new PreparedUpdate(info.Latest, staging, filesDir, files);
            }
            catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
            {
                throw new UpdateInstallException(Loc.T("délai dépassé", "timed out"));
            }
            catch (HttpRequestException ex)
            {
                throw new UpdateInstallException(Loc.T($"téléchargement impossible : {ex.Message}", $"download failed: {ex.Message}"), ex);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                throw new UpdateInstallException(ex.Message, ex);
            }
        }
        catch
        {
            TryDeleteDirectory(staging);
            throw;
        }
    }

    // Décompresse une archive plate : uniquement des fichiers à la racine avec un nom simple, sans doublon,
    // taille totale plafonnée (comptée sur les octets réellement décompressés). FortiVpnClient.exe obligatoire.
    // Renvoie les noms des fichiers dans l'ordre de l'archive.
    public static IReadOnlyList<string> ExtractFlat(string zipPath, string destinationDir)
    {
        string dest = Path.GetFullPath(destinationDir);
        using var zip = ZipFile.OpenRead(zipPath);
        if (zip.Entries.Count == 0 || zip.Entries.Count > MaxEntries)
            throw new UpdateInstallException(Loc.T("archive vide ou trop grande", "empty or oversized archive"));

        var names = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in zip.Entries)
        {
            string name = entry.FullName;
            if (!IsSafeEntryName(name))
                throw new UpdateInstallException(Loc.T($"élément refusé dans l'archive : « {Printable(name)} »",
                                                       $"entry refused in the archive: \"{Printable(name)}\""));
            if (!seen.Add(name))
                throw new UpdateInstallException(Loc.T($"élément en double dans l'archive : « {name} »", $"duplicate entry in the archive: \"{name}\""));
            names.Add(name);
        }
        if (!seen.Contains(ExeName))
            throw new UpdateInstallException(Loc.T($"{ExeName} absent de l'archive", $"{ExeName} missing from the archive"));

        long budget = MaxExtractedBytes;
        var buffer = new byte[81920];
        foreach (var entry in zip.Entries)
        {
            string target = Path.GetFullPath(Path.Combine(dest, entry.FullName));
            if (!string.Equals(Path.GetDirectoryName(target), dest.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase))
                throw new UpdateInstallException(Loc.T("chemin refusé dans l'archive", "path refused in the archive"));
            if (entry.Length > budget)
                throw new UpdateInstallException(Loc.T("contenu de l'archive trop gros", "archive content too large"));

            using var src = entry.Open();
            using var dst = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            int n;
            while ((n = src.Read(buffer, 0, buffer.Length)) > 0)
            {
                budget -= n;
                if (budget < 0)
                    throw new UpdateInstallException(Loc.T("contenu de l'archive trop gros", "archive content too large"));
                dst.Write(buffer, 0, n);
            }
        }
        return names;
    }

    private static string Printable(string s)
    {
        var sb = new StringBuilder();
        foreach (char c in s.Length > 80 ? s[..80] : s)
            sb.Append(char.IsControl(c) ? '?' : c);
        return sb.ToString();
    }

    // Windows : version du programme téléchargé = version annoncée ; wintun.dll signée par WireGuard LLC
    private static void VerifyExtracted(string filesDir, Version expected)
    {
        if (!OperatingSystem.IsWindows()) return;

        var vi = FileVersionInfo.GetVersionInfo(Path.Combine(filesDir, ExeName));
        if (vi.FileMajorPart != expected.Major || vi.FileMinorPart != expected.Minor || vi.FileBuildPart != expected.Build)
            throw new UpdateInstallException(Loc.T(
                $"le programme téléchargé est en version {vi.FileMajorPart}.{vi.FileMinorPart}.{vi.FileBuildPart} au lieu de {expected.ToString(3)}",
                $"the downloaded program is version {vi.FileMajorPart}.{vi.FileMinorPart}.{vi.FileBuildPart} instead of {expected.ToString(3)}"));

        string wintun = Path.Combine(filesDir, "wintun.dll");
        if (File.Exists(wintun) && WintunLoader.Verify(wintun) is { } problem)
            throw new UpdateInstallException(Loc.T($"wintun.dll refusée : {problem}", $"wintun.dll refused: {problem}"));
    }

    // ------------------------------------------------------------------ installation

    // Installe une mise à jour préparée dans le dossier de l'application
    public static void Install(PreparedUpdate update, string appDirectory) =>
        InstallFiles(update.FilesDirectory, appDirectory, update.Files);

    // Remplace les fichiers « files » de targetDir par ceux de sourceDir :
    //  1. copie de chaque nouveau fichier en « <nom>.new » à côté de l'ancien (rien n'est encore remplacé) ;
    //  2. pour chaque fichier : l'ancien est renommé « <nom>.old » (l'ancien .old supprimé d'abord), puis le .new prend
    //     son nom. Un exécutable ou une DLL en cours d'utilisation peut être renommé sous Windows.
    // En cas d'échec, tout est remis en place et UpdateInstallException indique la raison.
    public static void InstallFiles(string sourceDir, string targetDir, IReadOnlyList<string> files)
    {
        foreach (string name in files)
            if (!IsSafeEntryName(name))
                throw new UpdateInstallException(Loc.T($"nom de fichier refusé : « {Printable(name)} »", $"file name refused: \"{Printable(name)}\""));

        // 1. Copies « .new » (la copie prend les droits du dossier de l'application)
        var staged = new List<string>();
        try
        {
            foreach (string name in files)
            {
                string tmp = Path.Combine(targetDir, name + NewSuffix);
                if (File.Exists(tmp)) File.Delete(tmp);
                File.Copy(Path.Combine(sourceDir, name), tmp);
                staged.Add(tmp);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            foreach (string tmp in staged) TryDeleteFile(tmp);
            throw new UpdateInstallException(Loc.T($"copie des nouveaux fichiers impossible : {ex.Message}",
                                                   $"cannot copy the new files: {ex.Message}"), ex);
        }

        // 2. Échange par renommage
        var steps = new List<SwapStep>();
        try
        {
            foreach (string name in files)
            {
                var step = new SwapStep(Path.Combine(targetDir, name));
                steps.Add(step);
                if (File.Exists(step.Target))
                {
                    if (File.Exists(step.Old)) File.Delete(step.Old);
                    File.Move(step.Target, step.Old);
                    step.MovedOld = true;
                }
                File.Move(step.New, step.Target);
                step.MovedNew = true;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            string failed = steps.Count > 0 ? Path.GetFileName(steps[^1].Target) : "?";
            var failures = new List<string>();
            for (int i = steps.Count - 1; i >= 0; i--)
            {
                var s = steps[i];
                try
                {
                    if (s.MovedNew) File.Delete(s.Target);
                    if (s.MovedOld) File.Move(s.Old, s.Target, overwrite: true);
                }
                catch (Exception r) when (r is IOException or UnauthorizedAccessException)
                {
                    failures.Add($"{Path.GetFileName(s.Target)} ({r.Message})");
                }
            }
            foreach (string tmp in staged) TryDeleteFile(tmp);

            throw new UpdateInstallException(failures.Count == 0
                ? Loc.T($"remplacement de {failed} impossible ({ex.Message}) ; les fichiers d'origine ont été remis en place",
                        $"cannot replace {failed} ({ex.Message}); the original files were restored")
                : Loc.T($"remplacement de {failed} impossible ({ex.Message}) ; restauration incomplète : {string.Join(", ", failures)}. Les anciens fichiers sont en « .old » dans {targetDir}.",
                        $"cannot replace {failed} ({ex.Message}); incomplete restore: {string.Join(", ", failures)}. The old files are kept as \".old\" in {targetDir}."), ex);
        }

        // Anciens fichiers libres (pas l'exécutable en cours ni les DLL chargées) : supprimés tout de suite
        foreach (var s in steps)
            if (s.MovedOld) TryDeleteFile(s.Old);
    }

    private sealed class SwapStep(string target)
    {
        public string Target { get; } = target;
        public string Old { get; } = target + OldSuffix;
        public string New { get; } = target + NewSuffix;
        public bool MovedOld { get; set; }
        public bool MovedNew { get; set; }
    }

    // Au démarrage : supprime les « <nom>.old » / « <nom>.new » laissés par une mise à jour (seulement si <nom> existe
    // et est un nom de fichier simple). Fichiers encore verrouillés ignorés ; jamais d'exception.
    public static int CleanupLeftovers(string directory)
    {
        int deleted = 0;
        try
        {
            foreach (string path in Directory.EnumerateFiles(directory))
            {
                string name = Path.GetFileName(path);
                if (!name.EndsWith(OldSuffix, StringComparison.OrdinalIgnoreCase) && !name.EndsWith(NewSuffix, StringComparison.OrdinalIgnoreCase))
                    continue;
                string stem = name[..^OldSuffix.Length];
                if (!IsSafeEntryName(stem) || !File.Exists(Path.Combine(directory, stem))) continue;
                if (TryDeleteFile(path)) deleted++;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return deleted;
    }

    // ------------------------------------------------------------------ outils

    // Dossier temporaire neuf. Windows en administrateur : accès réservé à SYSTEM et aux Administrateurs (héritage coupé),
    // pour qu'un programme sans droits de la même session ne puisse pas modifier les fichiers entre vérification et installation.
    internal static string CreateStagingDirectory()
    {
        string path = Path.Combine(Path.GetTempPath(), "FortiVpnClient-update-" + Guid.NewGuid().ToString("N"));
        if (OperatingSystem.IsWindows() && IsElevatedWindows())
            CreatePrivateDirectoryWindows(path);
        else
            Directory.CreateDirectory(path);
        return path;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static bool IsElevatedWindows()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void CreatePrivateDirectoryWindows(string path)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).Create(security);
    }

    internal static void TryDeleteDirectory(string path)
    {
        try { if (Directory.Exists(path)) Directory.Delete(path, recursive: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private static bool TryDeleteFile(string path)
    {
        try { File.Delete(path); return true; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    // Progression transmise immédiatement (la conversion vers le fil de l'interface est faite par l'appelant)
    private sealed class InlineProgress<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }
}
