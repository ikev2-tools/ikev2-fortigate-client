using System.Diagnostics;
using System.Net.Http.Headers;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace FortiVpnClient.Core.Updates;

// Résultat d'une vérification : dernière version publiée, page de la publication, plus récente que la nôtre ?
// Tag et Assets (fichiers attachés) servent à l'installation intégrée de la version portable (UpdateInstaller).
public sealed record UpdateInfo(Version Latest, string Url, bool IsNewer, string? Tag = null, IReadOnlyList<ReleaseAsset>? Assets = null);

// Vérification des mises à jour : une simple lecture HTTPS de la dernière publication GitHub.
// Rien n'est téléchargé ici : l'utilisateur est informé et peut ouvrir la page, ou (Windows) accepter l'installation,
// faite après sa confirmation par UpdateInstaller (version portable) ou par le service (version installée).
// Aucune donnée envoyée hormis l'en-tête User-Agent (nom et version de l'application).
// Dans l'application graphique et la commande (sans droits) ; dans le service Windows seulement quand une application
// demande la mise à jour (InstalledUpdater : le service relit lui-même la dernière version, jamais celle de l'application).
public static class UpdateChecker
{
    public const string RepoUrl = "https://github.com/ikev2-tools/ikev2-fortigate-client";
    public const string ReleasesUrl = RepoUrl + "/releases";
    private const string LatestApiUrl = "https://api.github.com/repos/ikev2-tools/ikev2-fortigate-client/releases/latest";

    // Seules les pages de ce dépôt peuvent être ouvertes depuis une réponse du réseau
    private const string AllowedUrlPrefix = RepoUrl + "/";

    private static readonly Regex TagPattern = new(@"^v?([0-9]+)\.([0-9]+)\.([0-9]+)\z", RegexOptions.CultureInvariant);

    // Version de l'application (InformationalVersion « 1.2.0+commit » → 1.2.0), toujours sur 3 nombres
    public static Version CurrentVersion { get; } = ReadCurrentVersion();

    private static Version ReadCurrentVersion()
    {
        var asm = Assembly.GetEntryAssembly();
        string? info = asm?.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (info is not null)
        {
            string core = info.Split('+', '-')[0].Trim();
            if (ParseTag(core) is { } v) return v;
        }
        var n = asm?.GetName().Version;
        return n is null ? new Version(0, 0, 0) : new Version(n.Major, n.Minor, Math.Max(n.Build, 0));
    }

    // « v1.3.0 » ou « 1.3.0 » → 1.3.0 ; tout autre format (préversion, 4 nombres, texte) → null
    public static Version? ParseTag(string? tag)
    {
        if (string.IsNullOrEmpty(tag)) return null;
        var m = TagPattern.Match(tag);
        if (!m.Success) return null;
        return int.TryParse(m.Groups[1].Value, out int major)
               && int.TryParse(m.Groups[2].Value, out int minor)
               && int.TryParse(m.Groups[3].Value, out int build)
            ? new Version(major, minor, build)
            : null;
    }

    // Comparaison sur majeur.mineur.correctif (une 4ᵉ partie éventuelle est ignorée)
    public static bool IsNewer(Version latest, Version current)
    {
        static (int, int, int) Key(Version v) => (v.Major, v.Minor, Math.Max(v.Build, 0));
        return Key(latest).CompareTo(Key(current)) > 0;
    }

    // Lien de publication accepté seulement s'il pointe vers ce dépôt sur github.com (https)
    public static bool IsAllowedUrl(string? url) =>
        url is not null
        && url.StartsWith(AllowedUrlPrefix, StringComparison.Ordinal)
        && Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && uri.Host == "github.com"
        && uri.UserInfo.Length == 0
        && uri.IsDefaultPort;

    // Analyse la réponse de l'API GitHub (séparée de l'accès réseau pour les tests). null : réponse inutilisable.
    public static UpdateInfo? ParseRelease(string json, Version current)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            if (Bool(root, "draft") || Bool(root, "prerelease")) return null;

            string? tag = Str(root, "tag_name");
            var latest = ParseTag(tag);
            string? url = Str(root, "html_url");
            if (latest is null || !IsAllowedUrl(url)) return null;
            return new UpdateInfo(latest, url!, IsNewer(latest, current), tag, UpdateInstaller.ParseAssets(root));
        }
        catch (JsonException) { return null; }
    }

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static bool Bool(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;

    // Ouvre une page du dépôt dans le navigateur par défaut. Seuls les deux liens fixes et une page de
    // publication validée (IsAllowedUrl) sont acceptés : jamais une adresse arbitraire venue du réseau.
    public static bool OpenInBrowser(string url)
    {
        if (url != RepoUrl && url != ReleasesUrl && !IsAllowedUrl(url)) return false;
        try
        {
            ProcessStartInfo psi;
            if (OperatingSystem.IsWindows())
                psi = new ProcessStartInfo(url) { UseShellExecute = true };
            else
            {
                // Linux : xdg-open, l'adresse passée comme argument séparé (aucune interprétation par un shell)
                psi = new ProcessStartInfo(File.Exists("/usr/bin/xdg-open") ? "/usr/bin/xdg-open" : "xdg-open") { UseShellExecute = false };
                psi.ArgumentList.Add(url);
            }
            using var _ = Process.Start(psi);
            return true;
        }
        catch (Exception) { return false; }
    }

    // Interroge GitHub. null en cas d'échec (pas d'Internet, délai dépassé, réponse inattendue) : jamais d'exception.
    public static async Task<UpdateInfo?> CheckAsync(CancellationToken cancel = default)
    {
        try
        {
            using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false };
            // Réponse attendue : quelques Ko ; au-delà de 1 Mo, la lecture échoue (et la vérification aussi)
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10), MaxResponseContentBufferSize = 1_000_000 };
            using var request = new HttpRequestMessage(HttpMethod.Get, LatestApiUrl);
            request.Headers.UserAgent.Add(new ProductInfoHeaderValue("FortiVpnClient", CurrentVersion.ToString(3)));
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));

            using var response = await http.SendAsync(request, cancel).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode) return null;
            string json = await response.Content.ReadAsStringAsync(cancel).ConfigureAwait(false);
            return ParseRelease(json, CurrentVersion);
        }
        catch (Exception) { return null; }   // réseau, délai, annulation : « vérification impossible »
    }
}
