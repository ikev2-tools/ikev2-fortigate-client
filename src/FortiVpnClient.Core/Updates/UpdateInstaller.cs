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
using FortiVpnClient.Core.Security;
using FortiVpnClient.Core.Tunnel;

namespace FortiVpnClient.Core.Updates;

// Fichier attaché à une publication GitHub (nom, lien de téléchargement, taille annoncée)
public sealed record ReleaseAsset(string Name, string Url, long Size);

public enum UpdateStage { Downloading, Verifying, Extracting, Installing }

// Paquet à installer : version portable (application seule, archive plate) ou version installée
// (application + service Windows : zip du dossier « installable », voir release.ps1)
public enum UpdatePackage { Portable, Installer }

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
//  2. signature de SHA256SUMS.txt (SHA256SUMS.txt.sig, clé hors ligne du mainteneur, voir UpdateSignature) vérifiée,
//     puis empreinte SHA-256 du zip comparée à la ligne de SHA256SUMS.txt pour ce nom exact ;
//  3. décompression dans un dossier temporaire réservé aux administrateurs : archive plate, noms de fichiers simples
//     uniquement (aucun chemin, aucun « .. »), FortiVpnClient.exe obligatoire, version du programme vérifiée,
//     signature de wintun.dll vérifiée (WireGuard LLC) ;
//  4. remplacement par renommage dans le dossier de l'application : chaque fichier existant devient « <nom>.old »
//     (possible même pour l'exécutable en cours), le nouveau prend sa place ; en cas d'échec tout est remis en place.
// Les « .old » restants sont supprimés au démarrage suivant (CleanupLeftovers).
// Version installée (UpdatePackage.Installer) : même chemin, mais c'est le service (compte Système) qui télécharge
// et vérifie le zip de la version installable, puis un assistant (InstalledUpdate, UpdateApplier) remplace les fichiers.
public static class UpdateInstaller
{
    public const string ExeName = "FortiVpnClient.exe";
    public const string ServiceExeName = "FortiVpnClient.Service.exe";
    public const string WintunName = "wintun.dll";
    public const string InstallScriptName = "install.ps1";
    public const string SumsName = "SHA256SUMS.txt";
    public const long MaxPackageBytes = 300L * 1024 * 1024;
    public const long MaxSumsBytes = 64 * 1024;
    public const long MaxExtractedBytes = 600L * 1024 * 1024;
    public const int MaxEntries = 64;
    public const int MaxInstallerEntries = 256;
    private const int MaxDepth = 8;
    private const int MaxRedirects = 5;
    private const string OldSuffix = ".old";
    private const string NewSuffix = ".new";
    private const string RollbackSuffix = ".rollback";   // nouveau fichier écarté lors d'un retour arrière
    private static readonly string[] LeftoverSuffixes = { OldSuffix, NewSuffix, RollbackSuffix };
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

    // Nom exact de la version installable Windows (zip du dossier dist\windows\installable, voir release.ps1)
    public static string InstallerAssetName(Version v) => $"FortiVpnClient-{v.ToString(3)}-windows-installer.zip";

    public static string PackageAssetName(UpdatePackage kind, Version v) =>
        kind == UpdatePackage.Installer ? InstallerAssetName(v) : PortableAssetName(v);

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

    // Zip (portable ou installable), SHA256SUMS.txt et sa signature SHA256SUMS.txt.sig : noms exacts, liens exacts
    // vers ce dépôt, tailles plausibles. null si l'un des trois manque ou ne convient pas.
    public static (ReleaseAsset Package, ReleaseAsset Sums, ReleaseAsset Signature)? SelectAssets(UpdateInfo info,
        UpdatePackage kind = UpdatePackage.Portable)
    {
        if (info.Tag is null || info.Assets is null) return null;
        var package = Find(info, PackageAssetName(kind, info.Latest), MaxPackageBytes);
        var sums = Find(info, SumsName, MaxSumsBytes);
        var signature = Find(info, UpdateSignature.FileName, UpdateSignature.MaxFileBytes);
        return package is null || sums is null || signature is null ? null : (package, sums, signature);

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
        if (LeftoverSuffixes.Any(x => name.EndsWith(x, StringComparison.OrdinalIgnoreCase))) return false;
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

    // ------------------------------------------------------------------ signature de la publication

    // Message quand la publication ne convient pas : zip ou empreintes absents, ou publication non signée
    internal static string MissingAssetsMessage(UpdateInfo info, UpdatePackage kind)
    {
        bool hasSums = info.Assets?.Any(a => a.Name == SumsName) == true;
        bool hasSignature = info.Assets?.Any(a => a.Name == UpdateSignature.FileName) == true;
        if (hasSums && !hasSignature)
            return Loc.T($"cette publication n'est pas signée ({UpdateSignature.FileName} absent) : mise à jour refusée. "
                         + $"Si besoin, installez-la vous-même depuis la page de la publication : {info.Url}",
                         $"this release is not signed ({UpdateSignature.FileName} missing): update refused. "
                         + $"If needed, install it yourself from the release page: {info.Url}");
        return kind == UpdatePackage.Installer
            ? Loc.T("la publication ne contient pas la version installable pour Windows, son fichier d'empreintes (SHA256SUMS.txt) ou sa signature",
                    "the release does not contain the Windows installable version, its checksum file (SHA256SUMS.txt) or its signature")
            : Loc.T("la publication ne contient pas la version portable pour Windows, son fichier d'empreintes (SHA256SUMS.txt) ou sa signature",
                    "the release does not contain the Windows portable version, its checksum file (SHA256SUMS.txt) or its signature");
    }

    // Vérifie la signature de SHA256SUMS.txt ; lève UpdateInstallException (FR/EN) si elle est absente ou invalide
    internal static void VerifySumsSignature(byte[] sums, byte[] signatureFile, string releaseUrl) =>
        VerifySumsSignature(sums, signatureFile, releaseUrl, UpdateSignature.TrustedKeys);

    internal static void VerifySumsSignature(byte[] sums, byte[] signatureFile, string releaseUrl, IReadOnlyList<string> trustedKeys)
    {
        var result = UpdateSignature.Verify(sums, signatureFile, trustedKeys);
        if (result == SignatureCheck.Valid) return;
        string reasonFr = result switch
        {
            SignatureCheck.Malformed => "fichier de signature illisible",
            SignatureCheck.UnknownKey => "signée par une clé inconnue",
            _ => "signature invalide"
        };
        string reasonEn = result switch
        {
            SignatureCheck.Malformed => "unreadable signature file",
            SignatureCheck.UnknownKey => "signed with an unknown key",
            _ => "invalid signature"
        };
        throw new UpdateInstallException(Loc.T(
            $"la signature de la publication est refusée ({reasonFr}) : mise à jour refusée, rien n'a été installé. "
            + $"La publication a peut-être été modifiée ; voir la page de la publication : {releaseUrl}",
            $"the release signature was rejected ({reasonEn}): update refused, nothing was installed. "
            + $"The release may have been tampered with; see the release page: {releaseUrl}"));
    }

    // ------------------------------------------------------------------ préparation (téléchargement + vérifications)

    // Télécharge, vérifie et décompresse la version portable (ou, pour le service, la version installable).
    // Rien n'est modifié dans le dossier de l'application.
    // Lève UpdateInstallException (message FR/EN) ou OperationCanceledException (annulation).
    public static async Task<PreparedUpdate> PrepareAsync(UpdateInfo info, IProgress<UpdateProgress>? progress, CancellationToken cancel,
        UpdatePackage kind = UpdatePackage.Portable, string? stagingRoot = null)
    {
        if (!info.IsNewer)
            throw new UpdateInstallException(Loc.T("cette version n'est pas plus récente", "this version is not newer"));
        var (package, sums, signature) = SelectAssets(info, kind)
            ?? throw new UpdateInstallException(MissingAssetsMessage(info, kind));

        string staging = CreateStagingDirectory(stagingRoot);   // service : dossier protégé de ProgramData
        try
        {
            using var total = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            total.CancelAfter(TotalTimeout);
            try
            {
                using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false };
                using var http = new HttpMessageInvoker(handler);

                // Empreintes publiées avec la version, et leur signature (clé hors ligne du mainteneur) vérifiée
                // avant d'utiliser la moindre empreinte : jamais de repli sur une publication non signée
                using var sumsBuffer = new MemoryStream();
                await DownloadAsync(http, sums.Url, sumsBuffer, sums.Size, MaxSumsBytes, null, total.Token).ConfigureAwait(false);
                using var sigBuffer = new MemoryStream();
                await DownloadAsync(http, signature.Url, sigBuffer, signature.Size, UpdateSignature.MaxFileBytes, null, total.Token).ConfigureAwait(false);
                byte[] sumsBytes = sumsBuffer.ToArray();
                VerifySumsSignature(sumsBytes, sigBuffer.ToArray(), info.Url);
                string expected = FindHash(Encoding.UTF8.GetString(sumsBytes), package.Name)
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
                var files = kind == UpdatePackage.Installer ? ExtractInstaller(zipPath, filesDir) : ExtractFlat(zipPath, filesDir);
                VerifyExtracted(filesDir, info.Latest, kind);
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
    public static IReadOnlyList<string> ExtractFlat(string zipPath, string destinationDir) =>
        Extract(zipPath, destinationDir, allowFolders: false, MaxEntries, new[] { ExeName }, skip: null);

    // Décompresse le zip de la version installable (dossier « installable » : application, service, wintun.dll,
    // install.ps1). Comme install.ps1, seuls les fichiers à la racine sont installés : des sous-dossiers sont tolérés
    // (chaque partie du chemin doit être un nom simple : jamais de chemin absolu, de lecteur, de « .. », de flux « : »
    // ni de nom réservé) mais ne sont pas décompressés ; install.ps1 non plus. FortiVpnClient.exe,
    // FortiVpnClient.Service.exe et wintun.dll obligatoires. Renvoie les fichiers à installer, dans l'ordre de l'archive.
    public static IReadOnlyList<string> ExtractInstaller(string zipPath, string destinationDir) =>
        Extract(zipPath, destinationDir, allowFolders: true, MaxInstallerEntries,
            new[] { ExeName, ServiceExeName, WintunName }, skip: InstallScriptName);

    // Chemin d'un élément d'archive (« / » ou « \ » comme séparateur) découpé en parties, toutes des noms simples ;
    // null si refusé. Dossier (nom terminé par un séparateur) : isFolder = true.
    public static string[]? SplitEntryPath(string? fullName, out bool isFolder)
    {
        isFolder = false;
        if (string.IsNullOrEmpty(fullName) || fullName.Length > 1024) return null;
        string path = fullName.Replace('\\', '/');
        if (path.EndsWith('/'))
        {
            isFolder = true;
            path = path[..^1];
        }
        string[] parts = path.Split('/');
        if (parts.Length > MaxDepth) return null;
        foreach (string part in parts)
            if (!IsSafeEntryName(part)) return null;   // vide (« /x », « a//b »), « .. », « C: », « x:flux », nom réservé…
        return parts;
    }

    private static IReadOnlyList<string> Extract(string zipPath, string destinationDir, bool allowFolders, int maxEntries,
        string[] required, string? skip)
    {
        string dest = Path.GetFullPath(destinationDir);
        using var zip = ZipFile.OpenRead(zipPath);
        if (zip.Entries.Count == 0 || zip.Entries.Count > maxEntries)
            throw new UpdateInstallException(Loc.T("archive vide ou trop grande", "empty or oversized archive"));

        var names = new List<string>();
        var toExtract = new List<(ZipArchiveEntry Entry, string Name)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in zip.Entries)
        {
            string name = entry.FullName;
            bool isFolder = false;
            string[]? parts = allowFolders ? SplitEntryPath(name, out isFolder)
                : IsSafeEntryName(name) ? new[] { name } : null;
            if (parts is null)
                throw new UpdateInstallException(Loc.T($"élément refusé dans l'archive : « {Printable(name)} »",
                                                       $"entry refused in the archive: \"{Printable(name)}\""));
            if (!seen.Add(string.Join('/', parts) + (isFolder ? "/" : "")))
                throw new UpdateInstallException(Loc.T($"élément en double dans l'archive : « {Printable(name)} »",
                                                       $"duplicate entry in the archive: \"{Printable(name)}\""));
            // Dossiers et fichiers de sous-dossiers : vérifiés mais pas installés (comme install.ps1)
            if (isFolder || parts.Length > 1) continue;
            if (skip is not null && string.Equals(parts[0], skip, StringComparison.OrdinalIgnoreCase)) continue;
            names.Add(parts[0]);
            toExtract.Add((entry, parts[0]));
        }
        foreach (string r in required)
            if (!names.Contains(r, StringComparer.OrdinalIgnoreCase))
                throw new UpdateInstallException(Loc.T($"{r} absent de l'archive", $"{r} missing from the archive"));

        long budget = MaxExtractedBytes;
        var buffer = new byte[81920];
        foreach (var (entry, name) in toExtract)
        {
            string target = Path.GetFullPath(Path.Combine(dest, name));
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

    // Fichiers à installer depuis un dossier décompressé : fichiers à la racine, noms simples, sans install.ps1.
    // L'assistant de mise à jour relit ainsi la liste dans le dossier protégé, au lieu de la recevoir en argument.
    public static IReadOnlyList<string> ListInstallableFiles(string filesDir)
    {
        var names = new List<string>();
        foreach (string path in Directory.EnumerateFiles(filesDir))
        {
            string name = Path.GetFileName(path);
            if (string.Equals(name, InstallScriptName, StringComparison.OrdinalIgnoreCase)) continue;
            if (!IsSafeEntryName(name))
                throw new UpdateInstallException(Loc.T($"nom de fichier refusé : « {Printable(name)} »", $"file name refused: \"{Printable(name)}\""));
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new UpdateInstallException(Loc.T($"lien refusé : « {name} »", $"link refused: \"{name}\""));
            names.Add(name);
        }
        names.Sort(StringComparer.OrdinalIgnoreCase);
        return names;
    }

    internal static string Printable(string s)
    {
        var sb = new StringBuilder();
        foreach (char c in s.Length > 80 ? s[..80] : s)
            sb.Append(char.IsControl(c) ? '?' : c);
        return sb.ToString();
    }

    // Windows : version des programmes téléchargés = version annoncée ; wintun.dll signée par WireGuard LLC
    // (obligatoire dans la version installable : elle est chargée par le service, compte Système)
    internal static void VerifyExtracted(string filesDir, Version expected, UpdatePackage kind = UpdatePackage.Portable)
    {
        if (!OperatingSystem.IsWindows()) return;

        VerifyFileVersion(Path.Combine(filesDir, ExeName), expected);
        if (kind == UpdatePackage.Installer)
            VerifyFileVersion(Path.Combine(filesDir, ServiceExeName), expected);

        string wintun = Path.Combine(filesDir, WintunName);
        if (kind == UpdatePackage.Installer && !File.Exists(wintun))
            throw new UpdateInstallException(Loc.T($"{WintunName} absent de l'archive", $"{WintunName} missing from the archive"));
        if (File.Exists(wintun) && WintunLoader.Verify(wintun) is { } problem)
            throw new UpdateInstallException(Loc.T($"wintun.dll refusée : {problem}", $"wintun.dll refused: {problem}"));
    }

    // Version de fichier (majeur.mineur.correctif) d'un programme = version attendue
    internal static void VerifyFileVersion(string path, Version expected)
    {
        var vi = FileVersionInfo.GetVersionInfo(path);
        if (vi.FileMajorPart != expected.Major || vi.FileMinorPart != expected.Minor || vi.FileBuildPart != expected.Build)
            throw new UpdateInstallException(Loc.T(
                $"{Path.GetFileName(path)} est en version {vi.FileMajorPart}.{vi.FileMinorPart}.{vi.FileBuildPart} au lieu de {expected.ToString(3)}",
                $"{Path.GetFileName(path)} is version {vi.FileMajorPart}.{vi.FileMinorPart}.{vi.FileBuildPart} instead of {expected.ToString(3)}"));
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
    // Anciens fichiers supprimés ensuite quand c'est possible.
    public static void InstallFiles(string sourceDir, string targetDir, IReadOnlyList<string> files) =>
        SwapIn(sourceDir, targetDir, files).Commit();

    // Comme InstallFiles, mais les anciens fichiers restent en « .old » : FileSwap.Rollback() remet l'ancienne version
    // (version installée : si le service mis à jour ne démarre pas), FileSwap.Commit() supprime les « .old ».
    public static FileSwap SwapIn(string sourceDir, string targetDir, IReadOnlyList<string> files)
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
            var failures = Restore(steps);
            foreach (string tmp in staged) TryDeleteFile(tmp);

            throw new UpdateInstallException(failures.Count == 0
                ? Loc.T($"remplacement de {failed} impossible ({ex.Message}) ; les fichiers d'origine ont été remis en place",
                        $"cannot replace {failed} ({ex.Message}); the original files were restored")
                : Loc.T($"remplacement de {failed} impossible ({ex.Message}) ; restauration incomplète : {string.Join(", ", failures)}. Les anciens fichiers sont en « .old » dans {targetDir}.",
                        $"cannot replace {failed} ({ex.Message}); incomplete restore: {string.Join(", ", failures)}. The old files are kept as \".old\" in {targetDir}."), ex);
        }
        return new FileSwap(steps, targetDir);
    }

    // Remet les anciens fichiers, dans l'ordre inverse. Le nouveau fichier est d'abord écarté par renommage
    // (« .rollback », supprimé si possible) : cela marche même s'il est en cours d'exécution, contrairement à
    // un remplacement direct. Renvoie les fichiers qui n'ont pas pu être remis.
    private static List<string> Restore(List<SwapStep> steps)
    {
        var failures = new List<string>();
        for (int i = steps.Count - 1; i >= 0; i--)
        {
            var s = steps[i];
            try
            {
                if (s.MovedNew)
                {
                    if (File.Exists(s.Rollback)) File.Delete(s.Rollback);
                    File.Move(s.Target, s.Rollback);
                    s.MovedNew = false;
                    TryDeleteFile(s.Rollback);
                }
                if (s.MovedOld)
                {
                    File.Move(s.Old, s.Target);
                    s.MovedOld = false;
                }
            }
            catch (Exception r) when (r is IOException or UnauthorizedAccessException)
            {
                failures.Add($"{Path.GetFileName(s.Target)} ({r.Message})");
            }
        }
        return failures;
    }

    internal sealed class SwapStep(string target)
    {
        public string Target { get; } = target;
        public string Old { get; } = target + OldSuffix;
        public string New { get; } = target + NewSuffix;
        public string Rollback { get; } = target + RollbackSuffix;
        public bool MovedOld { get; set; }
        public bool MovedNew { get; set; }
    }

    // Fichiers échangés (SwapIn) : à valider (Commit) ou à annuler (Rollback), une seule fois
    public sealed class FileSwap
    {
        private readonly List<SwapStep> _steps;
        private readonly string _targetDir;
        private bool _done;

        internal FileSwap(List<SwapStep> steps, string targetDir)
        {
            _steps = steps;
            _targetDir = targetDir;
        }

        // Anciens fichiers libres (pas un exécutable en cours ni une DLL chargée) : supprimés tout de suite ;
        // les autres restent en « .old » jusqu'au nettoyage suivant (CleanupLeftovers)
        public void Commit()
        {
            if (_done) return;
            _done = true;
            foreach (var s in _steps)
                if (s.MovedOld) TryDeleteFile(s.Old);
        }

        // Remet l'ancienne version. UpdateInstallException si un fichier n'a pas pu être remis.
        public void Rollback()
        {
            if (_done) throw new InvalidOperationException("already committed or rolled back");
            _done = true;
            var failures = Restore(_steps);
            if (failures.Count > 0)
                throw new UpdateInstallException(Loc.T(
                    $"restauration incomplète : {string.Join(", ", failures)}. Les anciens fichiers sont en « .old » dans {_targetDir}.",
                    $"incomplete restore: {string.Join(", ", failures)}. The old files are kept as \".old\" in {_targetDir}."));
        }
    }

    // Au démarrage : supprime les « <nom>.old » / « <nom>.new » / « <nom>.rollback » laissés par une mise à jour
    // (seulement si <nom> existe et est un nom de fichier simple). Fichiers encore verrouillés ignorés ; jamais d'exception.
    public static int CleanupLeftovers(string directory)
    {
        int deleted = 0;
        try
        {
            foreach (string path in Directory.EnumerateFiles(directory))
            {
                string name = Path.GetFileName(path);
                string? suffix = LeftoverSuffixes.FirstOrDefault(x => name.EndsWith(x, StringComparison.OrdinalIgnoreCase));
                if (suffix is null) continue;
                string stem = name[..^suffix.Length];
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
    private const string StagingPrefix = "FortiVpnClient-update-";
    private static readonly Regex StagingName = new(@"^FortiVpnClient-update-[0-9a-f]{32}\z", RegexOptions.CultureInvariant);

    // root : dossier où créer le dossier temporaire (service : %ProgramData%\FortiVpnClient, protégé) ; null = dossier temporaire
    internal static string CreateStagingDirectory(string? root = null)
    {
        string path = Path.Combine(root ?? Path.GetTempPath(), StagingPrefix + Guid.NewGuid().ToString("N"));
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

    // Dossiers temporaires de mises à jour précédentes (service : l'assistant ne peut pas effacer le dossier d'où il
    // tourne) plus vieux que minAge, dans « root » (dossier temporaire par défaut). Jamais d'exception.
    // Le service tourne en SYSTEM et son dossier temporaire peut être C:\Windows\Temp, où un utilisateur peut créer
    // un dossier du même nom (avec des liens dedans). Seuls les dossiers dignes de confiance sont donc effacés
    // (isTrusted ; par défaut sous Windows : propriétaire SYSTEM ou Administrateurs, droits protégés réservés à ces
    // deux comptes, comme ceux créés par CreateStagingDirectory en administrateur : personne d'autre n'a pu y écrire),
    // et l'effacement ne suit jamais un lien, à aucune profondeur (DeleteTreeNoFollow).
    public static int CleanupStaleStaging(TimeSpan minAge, string? root = null, Func<DirectoryInfo, bool>? isTrusted = null)
    {
        isTrusted ??= IsTrustedStagingDirectory;
        int deleted = 0;
        try
        {
            foreach (string dir in Directory.EnumerateDirectories(root ?? Path.GetTempPath(), StagingPrefix + "*"))
            {
                var info = new DirectoryInfo(dir);
                if (!StagingName.IsMatch(info.Name) || IsLink(info)) continue;
                if (DateTime.UtcNow - info.LastWriteTimeUtc < minAge) continue;
                if (!isTrusted(info)) continue;
                TryDeleteDirectory(dir);
                if (!Directory.Exists(dir)) deleted++;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return deleted;
    }

    // Windows : dossier créé par un administrateur ou SYSTEM avec des droits réservés (voir CreatePrivateDirectoryWindows).
    // Ailleurs (non utilisé par un service) : accepté, l'effacement ne suivant de toute façon aucun lien.
    internal static bool IsTrustedStagingDirectory(DirectoryInfo dir)
    {
        if (!OperatingSystem.IsWindows()) return true;
        try
        {
            return !IsLink(dir) && ServerPinStore.IsTrustedSecurity(
                dir.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access), requireProtected: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { return false; }
    }

    private static bool IsLink(FileSystemInfo info) =>
        (info.Attributes & FileAttributes.ReparsePoint) != 0 || info.LinkTarget is not null;

    // Efface un dossier et son contenu sans jamais suivre un lien : chaque entrée est examinée sans la suivre ; un
    // lien (symbolique, jonction, ou tout point d'analyse) est supprimé en tant que lien, jamais parcouru.
    internal static void DeleteTreeNoFollow(string path)
    {
        var dir = new DirectoryInfo(path);
        if (!dir.Exists) return;
        if (IsLink(dir)) { DeleteLink(dir); return; }
        foreach (var entry in dir.EnumerateFileSystemInfos("*", new EnumerationOptions
                 { RecurseSubdirectories = false, AttributesToSkip = 0, IgnoreInaccessible = false, ReturnSpecialDirectories = false }))
        {
            if (IsLink(entry)) DeleteLink(entry);
            else if (entry is DirectoryInfo sub) DeleteTreeNoFollow(sub.FullName);
            else
            {
                if ((entry.Attributes & FileAttributes.ReadOnly) != 0) entry.Attributes &= ~FileAttributes.ReadOnly;
                File.Delete(entry.FullName);
            }
        }
        Directory.Delete(path, recursive: false);
    }

    // Windows : un lien vers un dossier (jonction, lien symbolique de dossier) se supprime comme un dossier vide
    // (RemoveDirectory retire le lien, pas la cible) ; Linux : unlink.
    private static void DeleteLink(FileSystemInfo link)
    {
        if (OperatingSystem.IsWindows() && (link is DirectoryInfo || (link.Attributes & FileAttributes.Directory) != 0))
            Directory.Delete(link.FullName, recursive: false);
        else
            File.Delete(link.FullName);
    }

    internal static void TryDeleteDirectory(string path)
    {
        try { DeleteTreeNoFollow(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private static bool TryDeleteFile(string path)
    {
        try { File.Delete(path); return true; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    // Progression transmise immédiatement (la conversion vers le fil de l'interface est faite par l'appelant)
    internal sealed class InlineProgress<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }
}
