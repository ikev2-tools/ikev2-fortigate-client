using System.IO.Compression;
using System.Net;
using System.Text;
using FortiVpnClient.Core.Updates;

namespace FortiVpnClient.Tests.Updates;

// Installation intégrée de la version portable : choix des fichiers, empreintes, liens et redirections,
// contenu de l'archive, remplacement par renommage et retour arrière (dossiers temporaires, réseau simulé)
public class UpdateInstallerTests : IDisposable
{
    private const string Download = "https://github.com/ikev2-tools/ikev2-fortigate-client/releases/download/";
    private static readonly string Hash = new('a', 64);
    private readonly string _root = Path.Combine(Path.GetTempPath(), "fvc-update-tests-" + Guid.NewGuid().ToString("N"));

    public UpdateInstallerTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, true); } catch (Exception) { }
    }

    private string Dir(string name) => Directory.CreateDirectory(Path.Combine(_root, name)).FullName;

    // ------------------------------------------------------------------ publication

    private static string ReleaseJson(string assets) => $$"""
        { "tag_name": "v1.4.0", "html_url": "https://github.com/ikev2-tools/ikev2-fortigate-client/releases/tag/v1.4.0",
          "assets": [ {{assets}} ] }
        """;

    private static string Asset(string name, string? url = null, long size = 1000) =>
        $$"""{ "name": "{{name}}", "browser_download_url": "{{url ?? Download + "v1.4.0/" + name}}", "size": {{size}} }""";

    private static UpdateInfo Parse(string json) => UpdateChecker.ParseRelease(json, new Version(1, 3, 0))!;

    [Fact]
    public void Fichiers_de_la_publication_trouves()
    {
        var info = Parse(ReleaseJson(string.Join(",",
            Asset("FortiVpnClient-1.4.0-windows-installer.zip"),
            Asset("FortiVpnClient-1.4.0-windows-portable.zip", size: 50_000_000),
            Asset("SHA256SUMS.txt", size: 600),
            Asset("SHA256SUMS.txt.sig", size: 120),
            """{ "name": 3 }""")));
        Assert.Equal("v1.4.0", info.Tag);
        Assert.Equal(4, info.Assets!.Count);

        var sel = UpdateInstaller.SelectAssets(info);
        Assert.NotNull(sel);
        Assert.Equal("FortiVpnClient-1.4.0-windows-portable.zip", sel!.Value.Package.Name);
        Assert.Equal(Download + "v1.4.0/FortiVpnClient-1.4.0-windows-portable.zip", sel.Value.Package.Url);
        Assert.Equal(50_000_000, sel.Value.Package.Size);
        Assert.Equal("SHA256SUMS.txt", sel.Value.Sums.Name);
        Assert.Equal("SHA256SUMS.txt.sig", sel.Value.Signature.Name);
    }

    [Theory]
    [InlineData("FortiVpnClient-1.3.0-windows-portable.zip", null, 1000)]                    // autre version
    [InlineData("FortiVpnClient-1.4.0-windows-portable.zip", "https://evil.example/v1.4.0/x.zip", 1000)]
    [InlineData("FortiVpnClient-1.4.0-windows-portable.zip", "http://github.com/ikev2-tools/ikev2-fortigate-client/releases/download/v1.4.0/FortiVpnClient-1.4.0-windows-portable.zip", 1000)]
    [InlineData("FortiVpnClient-1.4.0-windows-portable.zip", "https://github.com/other/repo/releases/download/v1.4.0/FortiVpnClient-1.4.0-windows-portable.zip", 1000)]
    [InlineData("FortiVpnClient-1.4.0-windows-portable.zip", "https://github.com/ikev2-tools/ikev2-fortigate-client/releases/download/v1.3.0/FortiVpnClient-1.4.0-windows-portable.zip", 1000)]
    [InlineData("FortiVpnClient-1.4.0-windows-portable.zip", "https://github.com/ikev2-tools/ikev2-fortigate-client/releases/download/v1.4.0/FortiVpnClient-1.4.0-windows-portable.zip?x=1", 1000)]
    [InlineData("FortiVpnClient-1.4.0-windows-portable.zip", null, 0)]                        // taille absente
    [InlineData("FortiVpnClient-1.4.0-windows-portable.zip", null, 400L * 1024 * 1024)]      // trop gros
    public void Zip_portable_refuse(string name, string? url, long size)
    {
        var info = Parse(ReleaseJson(Asset(name, url, size) + "," + Asset("SHA256SUMS.txt")));
        Assert.Null(UpdateInstaller.SelectAssets(info));
    }

    [Fact]
    public void Sans_empreintes_refuse()
    {
        var info = Parse(ReleaseJson(Asset("FortiVpnClient-1.4.0-windows-portable.zip")));
        Assert.Null(UpdateInstaller.SelectAssets(info));
    }

    [Fact]
    public void Fichier_en_double_refuse()
    {
        var info = Parse(ReleaseJson(string.Join(",", Asset("FortiVpnClient-1.4.0-windows-portable.zip"),
            Asset("FortiVpnClient-1.4.0-windows-portable.zip"), Asset("SHA256SUMS.txt"))));
        Assert.Null(UpdateInstaller.SelectAssets(info));
    }

    [Fact]
    public void Empreintes_trop_grosses_refusees()
    {
        var info = Parse(ReleaseJson(Asset("FortiVpnClient-1.4.0-windows-portable.zip") + "," + Asset("SHA256SUMS.txt", size: 100_000)));
        Assert.Null(UpdateInstaller.SelectAssets(info));
    }

    // ------------------------------------------------------------------ SHA256SUMS.txt

    [Fact]
    public void Empreinte_trouvee_pour_le_nom_exact()
    {
        string other = new('b', 64);
        string sums = $"{other}  FortiVpnClient-1.4.0-windows-portable.zip.bak\r\n{Hash.ToUpperInvariant()}  FortiVpnClient-1.4.0-windows-portable.zip\r\n{other}  SHA256SUMS.txt\r\n";
        Assert.Equal(Hash, UpdateInstaller.FindHash(sums, "FortiVpnClient-1.4.0-windows-portable.zip"));
        Assert.Equal(Hash, UpdateInstaller.FindHash($"{Hash} *x.zip\n", "x.zip"));   // mode binaire
    }

    [Theory]
    [InlineData("")]
    [InlineData("aaaa  x.zip")]                                                            // empreinte trop courte
    [InlineData("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  x.zip")]  // pas de l'hexadécimal
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  X.zip")]  // casse du nom différente
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  x.zip.sig")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  x.zip\nbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  x.zip")]   // contradictoire
    public void Empreinte_absente(string sums) => Assert.Null(UpdateInstaller.FindHash(sums, "x.zip"));

    // ------------------------------------------------------------------ liens et redirections

    [Theory]
    [InlineData("https://github.com/ikev2-tools/ikev2-fortigate-client/releases/download/v1.4.0/a.zip", true)]
    [InlineData("https://objects.githubusercontent.com/github-production-release-asset/123?sig=x", true)]
    [InlineData("https://release-assets.githubusercontent.com/github-production-release-asset/1/2?sp=r", true)]
    [InlineData("http://objects.githubusercontent.com/x", false)]
    [InlineData("https://githubusercontent.com/x", false)]
    [InlineData("https://objects.githubusercontent.com.evil.example/x", false)]
    [InlineData("https://evilgithubusercontent.com/x", false)]
    [InlineData("https://objects.githubusercontent.com:8443/x", false)]
    [InlineData("https://user@objects.githubusercontent.com/x", false)]
    [InlineData("https://evil.example/x", false)]
    [InlineData("ftp://github.com/x", false)]
    public void Redirections(string url, bool allowed) => Assert.Equal(allowed, UpdateInstaller.IsAllowedRedirect(new Uri(url)));

    [Theory]
    [InlineData(Download + "v1.4.0/a.zip", true)]
    [InlineData("https://github.com/ikev2-tools/ikev2-fortigate-client/releases/tag/v1.4.0", false)]
    [InlineData("https://objects.githubusercontent.com/x", false)]
    [InlineData("https://github.com:444/ikev2-tools/ikev2-fortigate-client/releases/download/v1.4.0/a.zip", false)]
    [InlineData(Download + "v1.4.0/a.zip#x", false)]
    [InlineData(null, false)]
    public void Lien_de_depart(string? url, bool allowed) => Assert.Equal(allowed, UpdateInstaller.IsAllowedDownloadUrl(url));

    // Serveur simulé : réponses données à l'avance, adresses demandées notées
    private sealed class FakeHandler(Func<Uri, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = new();
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!);
            return Task.FromResult(respond(request.RequestUri!));
        }
    }

    private static HttpResponseMessage Redirect(string to)
    {
        var r = new HttpResponseMessage(HttpStatusCode.Found);
        r.Headers.Location = new Uri(to);
        return r;
    }

    private static HttpResponseMessage Body(byte[] data) => new(HttpStatusCode.OK) { Content = new ByteArrayContent(data) };

    [Fact]
    public async Task Telechargement_suit_la_redirection_vers_githubusercontent()
    {
        byte[] data = Encoding.ASCII.GetBytes("contenu");
        var handler = new FakeHandler(u => u.Host == "github.com"
            ? Redirect("https://objects.githubusercontent.com/asset?sig=1")
            : Body(data));
        using var http = new HttpMessageInvoker(handler);
        using var dest = new MemoryStream();
        await UpdateInstaller.DownloadAsync(http, Download + "v1.4.0/a.zip", dest, data.Length, 1000, null, CancellationToken.None);
        Assert.Equal(data, dest.ToArray());
        Assert.Equal(2, handler.Requests.Count);
    }

    [Theory]
    [InlineData("https://evil.example/asset")]
    [InlineData("http://objects.githubusercontent.com/asset")]
    public async Task Telechargement_refuse_une_redirection_etrangere(string target)
    {
        var handler = new FakeHandler(u => u.Host == "github.com" ? Redirect(target) : Body(new byte[3]));
        using var http = new HttpMessageInvoker(handler);
        await Assert.ThrowsAsync<UpdateInstallException>(() => UpdateInstaller.DownloadAsync(http, Download + "v1.4.0/a.zip",
            new MemoryStream(), 3, 1000, null, CancellationToken.None));
        Assert.Single(handler.Requests);   // la destination refusée n'est jamais contactée
    }

    [Fact]
    public async Task Telechargement_refuse_une_boucle_de_redirections()
    {
        var handler = new FakeHandler(_ => Redirect("https://objects.githubusercontent.com/again"));
        using var http = new HttpMessageInvoker(handler);
        await Assert.ThrowsAsync<UpdateInstallException>(() => UpdateInstaller.DownloadAsync(http, Download + "v1.4.0/a.zip",
            new MemoryStream(), 0, 1000, null, CancellationToken.None));
    }

    [Theory]
    [InlineData(2000, 0, 1000)]    // plus gros que le plafond
    [InlineData(50, 40, 1000)]     // plus gros que la taille annoncée
    [InlineData(30, 40, 1000)]     // incomplet
    public async Task Telechargement_taille_controlee(int actual, long expected, long max)
    {
        var handler = new FakeHandler(_ => Body(new byte[actual]));
        using var http = new HttpMessageInvoker(handler);
        await Assert.ThrowsAsync<UpdateInstallException>(() => UpdateInstaller.DownloadAsync(http, Download + "v1.4.0/a.zip",
            new MemoryStream(), expected, max, null, CancellationToken.None));
    }

    [Fact]
    public async Task Telechargement_refuse_un_lien_de_depart_etranger()
    {
        var handler = new FakeHandler(_ => Body(new byte[3]));
        using var http = new HttpMessageInvoker(handler);
        await Assert.ThrowsAsync<UpdateInstallException>(() => UpdateInstaller.DownloadAsync(http, "https://evil.example/a.zip",
            new MemoryStream(), 3, 1000, null, CancellationToken.None));
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Telechargement_erreur_http()
    {
        var handler = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        using var http = new HttpMessageInvoker(handler);
        await Assert.ThrowsAsync<UpdateInstallException>(() => UpdateInstaller.DownloadAsync(http, Download + "v1.4.0/a.zip",
            new MemoryStream(), 3, 1000, null, CancellationToken.None));
    }

    // ------------------------------------------------------------------ archive

    [Theory]
    [InlineData("FortiVpnClient.exe", true)]
    [InlineData("wintun.dll", true)]
    [InlineData("D3DCompiler_47_cor3.dll", true)]
    [InlineData("LISEZMOI.txt", true)]
    [InlineData("../FortiVpnClient.exe", false)]
    [InlineData("..\\FortiVpnClient.exe", false)]
    [InlineData("sub/FortiVpnClient.exe", false)]
    [InlineData("sub\\x.dll", false)]
    [InlineData("sub/", false)]
    [InlineData("/etc/passwd", false)]
    [InlineData("C:\\Windows\\x.dll", false)]
    [InlineData("C:x.dll", false)]
    [InlineData("..", false)]
    [InlineData(".", false)]
    [InlineData("a..dll", false)]
    [InlineData(".hidden", false)]
    [InlineData("x.dll.", false)]
    [InlineData("x.dll ", false)]
    [InlineData("x.dll:stream", false)]
    [InlineData("CON", false)]
    [InlineData("nul.txt", false)]
    [InlineData("FortiVpnClient.exe.old", false)]
    [InlineData("wintun.dll.new", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Noms_d_elements(string? name, bool ok) => Assert.Equal(ok, UpdateInstaller.IsSafeEntryName(name));

    private string MakeZip(params (string Name, string Content)[] entries)
    {
        string path = Path.Combine(_root, Guid.NewGuid().ToString("N") + ".zip");
        using var zip = ZipFile.Open(path, ZipArchiveMode.Create);
        foreach (var (name, content) in entries)
        {
            var e = zip.CreateEntry(name);
            if (name.EndsWith('/')) continue;
            using var w = new StreamWriter(e.Open());
            w.Write(content);
        }
        return path;
    }

    [Fact]
    public void Archive_plate_decompressee()
    {
        string zip = MakeZip(("FortiVpnClient.exe", "exe v2"), ("wintun.dll", "dll"), ("LISEZMOI.txt", "lis-moi"));
        string dest = Dir("out");
        var files = UpdateInstaller.ExtractFlat(zip, dest);
        Assert.Equal(new[] { "FortiVpnClient.exe", "wintun.dll", "LISEZMOI.txt" }, files);
        Assert.Equal("exe v2", File.ReadAllText(Path.Combine(dest, "FortiVpnClient.exe")));
    }

    [Theory]
    [InlineData("../evil.dll")]
    [InlineData("sub/x.dll")]
    [InlineData("sub/")]
    [InlineData("..\\evil.dll")]
    public void Archive_avec_chemin_refusee(string bad)
    {
        string zip = MakeZip(("FortiVpnClient.exe", "exe"), (bad, "x"));
        string dest = Dir("out");
        Assert.Throws<UpdateInstallException>(() => UpdateInstaller.ExtractFlat(zip, dest));
        Assert.Empty(Directory.EnumerateFileSystemEntries(dest));            // rien écrit
        Assert.False(File.Exists(Path.Combine(_root, "evil.dll")));
    }

    [Fact]
    public void Archive_sans_executable_refusee()
    {
        string zip = MakeZip(("wintun.dll", "dll"));
        Assert.Throws<UpdateInstallException>(() => UpdateInstaller.ExtractFlat(zip, Dir("out")));
    }

    [Fact]
    public void Archive_avec_doublon_refusee()
    {
        string zip = MakeZip(("FortiVpnClient.exe", "a"), ("fortivpnclient.EXE", "b"));
        Assert.Throws<UpdateInstallException>(() => UpdateInstaller.ExtractFlat(zip, Dir("out")));
    }

    // ------------------------------------------------------------------ remplacement et retour arrière

    private static void Write(string dir, string name, string content) => File.WriteAllText(Path.Combine(dir, name), content);
    private static string Read(string dir, string name) => File.ReadAllText(Path.Combine(dir, name));

    [Fact]
    public void Remplacement_par_renommage()
    {
        string app = Dir("app"), src = Dir("src");
        Write(app, "FortiVpnClient.exe", "v1");
        Write(app, "wintun.dll", "w1");
        Write(app, "profil-utilisateur.json", "à garder");
        Write(src, "FortiVpnClient.exe", "v2");
        Write(src, "wintun.dll", "w2");
        Write(src, "nouveau.dll", "n2");

        // L'exécutable « en cours » : ouvert avec partage suppression pendant l'échange (le renommage reste permis)
        using (new FileStream(Path.Combine(app, "FortiVpnClient.exe"), FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
            UpdateInstaller.InstallFiles(src, app, new[] { "FortiVpnClient.exe", "wintun.dll", "nouveau.dll" });

        Assert.Equal("v2", Read(app, "FortiVpnClient.exe"));
        Assert.Equal("w2", Read(app, "wintun.dll"));
        Assert.Equal("n2", Read(app, "nouveau.dll"));
        Assert.Equal("à garder", Read(app, "profil-utilisateur.json"));
        Assert.Empty(Directory.GetFiles(app, "*.new"));
        Assert.Empty(Directory.GetFiles(app, "*.old"));   // anciens fichiers libres : supprimés aussitôt
    }

    [Fact]
    public void Ancien_old_remplace()
    {
        string app = Dir("app"), src = Dir("src");
        Write(app, "FortiVpnClient.exe", "v2");
        Write(app, "FortiVpnClient.exe.old", "v1");
        Write(src, "FortiVpnClient.exe", "v3");
        UpdateInstaller.InstallFiles(src, app, new[] { "FortiVpnClient.exe" });
        Assert.Equal("v3", Read(app, "FortiVpnClient.exe"));
    }

    [Fact]
    public void Echec_pendant_l_echange_tout_est_remis_en_place()
    {
        string app = Dir("app"), src = Dir("src");
        Write(app, "FortiVpnClient.exe", "v1");
        Write(app, "wintun.dll", "w1");
        Write(src, "FortiVpnClient.exe", "v2");
        Write(src, "wintun.dll", "w2");

        // wintun.dll verrouillée sans partage : son renommage échoue après celui de l'exécutable
        using (new FileStream(Path.Combine(app, "wintun.dll"), FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var ex = Assert.Throws<UpdateInstallException>(() =>
                UpdateInstaller.InstallFiles(src, app, new[] { "FortiVpnClient.exe", "wintun.dll" }));
            Assert.Contains("wintun", ex.Message + ex.InnerException?.Message, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Equal("v1", Read(app, "FortiVpnClient.exe"));
        Assert.Equal("w1", Read(app, "wintun.dll"));
        Assert.Equal(new[] { "FortiVpnClient.exe", "wintun.dll" },
            Directory.GetFiles(app).Select(Path.GetFileName).OrderBy(n => n, StringComparer.Ordinal));
    }

    [Fact]
    public void Echec_pendant_la_copie_rien_ne_change()
    {
        string app = Dir("app"), src = Dir("src");
        Write(app, "FortiVpnClient.exe", "v1");
        Write(src, "FortiVpnClient.exe", "v2");   // « absent.dll » manque dans la source
        Assert.Throws<UpdateInstallException>(() => UpdateInstaller.InstallFiles(src, app, new[] { "FortiVpnClient.exe", "absent.dll" }));
        Assert.Equal("v1", Read(app, "FortiVpnClient.exe"));
        Assert.Single(Directory.GetFiles(app));
    }

    [Fact]
    public void Nom_dangereux_refuse_avant_toute_modification()
    {
        string app = Dir("app"), src = Dir("src");
        Write(app, "FortiVpnClient.exe", "v1");
        Assert.Throws<UpdateInstallException>(() => UpdateInstaller.InstallFiles(src, app, new[] { "..\\x.dll" }));
        Assert.Single(Directory.GetFiles(app));
    }

    [Fact]
    public void Nettoyage_ne_touche_que_les_restes()
    {
        string app = Dir("app");
        Write(app, "FortiVpnClient.exe", "v");
        Write(app, "FortiVpnClient.exe.old", "o");
        Write(app, "wintun.dll.new", "n");          // wintun.dll absent : gardé
        Write(app, "notes.old", "à moi");          // pas de « notes » : gardé
        Write(app, "LISEZMOI.txt", "l");
        Write(app, "LISEZMOI.txt.new", "n");
        Assert.Equal(2, UpdateInstaller.CleanupLeftovers(app));
        Assert.Equal(new[] { "FortiVpnClient.exe", "LISEZMOI.txt", "notes.old", "wintun.dll.new" },
            Directory.GetFiles(app).Select(Path.GetFileName).OrderBy(n => n, StringComparer.Ordinal));
    }

    [Fact]
    public void Nettoyage_dossier_absent_sans_exception() =>
        Assert.Equal(0, UpdateInstaller.CleanupLeftovers(Path.Combine(_root, "absent")));

    [Fact]
    public async Task Preparation_refusee_sans_fichiers_de_publication()
    {
        var info = new UpdateInfo(new Version(9, 0, 0), UpdateChecker.ReleasesUrl + "/tag/v9.0.0", true);
        await Assert.ThrowsAsync<UpdateInstallException>(() => UpdateInstaller.PrepareAsync(info, null, CancellationToken.None));
    }

    [Fact]
    public void Nom_du_zip_portable() =>
        Assert.Equal("FortiVpnClient-1.4.0-windows-portable.zip", UpdateInstaller.PortableAssetName(new Version(1, 4, 0)));
}
