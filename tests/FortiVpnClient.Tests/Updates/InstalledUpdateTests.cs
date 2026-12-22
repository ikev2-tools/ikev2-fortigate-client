using System.IO.Compression;
using FortiVpnClient.Core.Ipc;
using FortiVpnClient.Core.Updates;

namespace FortiVpnClient.Tests.Updates;

// Mise à jour de la version installée par le service : autorisation de la demande, zip de la version installable,
// arguments de l'assistant, fichier de résultat, échange de fichiers et retour arrière, déroulé de l'assistant
// (gestionnaire de services simulé, dossiers temporaires)
public class InstalledUpdateTests : IDisposable
{
    private const string Download = "https://github.com/ikev2-tools/ikev2-fortigate-client/releases/download/";
    private const string Alice = "S-1-5-21-1-2-3-1001";
    private const string Bob = "S-1-5-21-1-2-3-1002";
    private static readonly DateTime Now = new(2026, 12, 15, 12, 0, 0, DateTimeKind.Utc);
    private readonly string _root = Path.Combine(Path.GetTempPath(), "fvc-installed-update-tests-" + Guid.NewGuid().ToString("N"));

    public InstalledUpdateTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, true); } catch (Exception) { }
    }

    private string Dir(params string[] parts) => Directory.CreateDirectory(Path.Combine(new[] { _root }.Concat(parts).ToArray())).FullName;

    // ------------------------------------------------------------------ autorisation

    [Fact]
    public void Utilisateur_seul_autorise() =>
        Assert.Equal(UpdateRequestDecision.Allowed, InstalledUpdate.Authorize(false, Alice, Array.Empty<string?>(), false, null, Now));

    [Fact]
    public void Utilisateur_avec_ses_propres_connexions_autorise() =>
        Assert.Equal(UpdateRequestDecision.Allowed, InstalledUpdate.Authorize(false, Alice, new string?[] { Alice, Alice }, false, null, Now));

    [Theory]
    [InlineData(Bob)]
    [InlineData(null)]   // connexion dont le compte est inconnu
    public void Connexion_d_un_autre_compte_refusee_sauf_administrateur(string? other)
    {
        Assert.Equal(UpdateRequestDecision.OtherUsersConnected,
            InstalledUpdate.Authorize(false, Alice, new[] { Alice, other }, false, null, Now));
        Assert.Equal(UpdateRequestDecision.Allowed,
            InstalledUpdate.Authorize(true, Alice, new[] { Alice, other }, false, null, Now));
    }

    [Fact]
    public void Une_seule_mise_a_jour_a_la_fois_meme_pour_un_administrateur()
    {
        Assert.Equal(UpdateRequestDecision.Busy, InstalledUpdate.Authorize(false, Alice, Array.Empty<string?>(), true, null, Now));
        Assert.Equal(UpdateRequestDecision.Busy, InstalledUpdate.Authorize(true, Alice, Array.Empty<string?>(), true, null, Now));
    }

    [Fact]
    public void Demandes_trop_rapprochees_refusees()
    {
        Assert.Equal(UpdateRequestDecision.TooSoon,
            InstalledUpdate.Authorize(false, Alice, Array.Empty<string?>(), false, Now.AddSeconds(-30), Now));
        Assert.Equal(UpdateRequestDecision.Allowed,
            InstalledUpdate.Authorize(false, Alice, Array.Empty<string?>(), false, Now.AddMinutes(-3), Now));
        Assert.Equal(UpdateRequestDecision.Allowed,   // administrateur : pas de délai
            InstalledUpdate.Authorize(true, Alice, Array.Empty<string?>(), false, Now.AddSeconds(-30), Now));
    }

    [Theory]
    [InlineData("?")]
    [InlineData("")]
    public void Compte_inconnu_refuse(string caller) =>
        Assert.Equal(UpdateRequestDecision.UnknownCaller, InstalledUpdate.Authorize(false, caller, Array.Empty<string?>(), false, null, Now));

    [Fact]
    public void Chaque_refus_a_un_message()
    {
        foreach (var d in Enum.GetValues<UpdateRequestDecision>().Where(d => d != UpdateRequestDecision.Allowed))
            Assert.NotEmpty(InstalledUpdate.RefusalMessage(d));
    }

    // ------------------------------------------------------------------ publication : zip de la version installable

    [Fact]
    public void Zip_installable_choisi_pour_le_service()
    {
        string json = $$"""
            { "tag_name": "v1.5.0", "html_url": "https://github.com/ikev2-tools/ikev2-fortigate-client/releases/tag/v1.5.0",
              "assets": [
                { "name": "FortiVpnClient-1.5.0-windows-installer.zip", "browser_download_url": "{{Download}}v1.5.0/FortiVpnClient-1.5.0-windows-installer.zip", "size": 60000000 },
                { "name": "FortiVpnClient-1.5.0-windows-portable.zip", "browser_download_url": "{{Download}}v1.5.0/FortiVpnClient-1.5.0-windows-portable.zip", "size": 50000000 },
                { "name": "SHA256SUMS.txt", "browser_download_url": "{{Download}}v1.5.0/SHA256SUMS.txt", "size": 600 },
                { "name": "SHA256SUMS.txt.sig", "browser_download_url": "{{Download}}v1.5.0/SHA256SUMS.txt.sig", "size": 120 } ] }
            """;
        var info = UpdateChecker.ParseRelease(json, new Version(1, 4, 0))!;
        Assert.Equal("FortiVpnClient-1.5.0-windows-installer.zip", UpdateInstaller.SelectAssets(info, UpdatePackage.Installer)!.Value.Package.Name);
        Assert.Equal("FortiVpnClient-1.5.0-windows-portable.zip", UpdateInstaller.SelectAssets(info)!.Value.Package.Name);
    }

    [Fact]
    public void Zip_installable_absent_refuse()
    {
        string json = $$"""
            { "tag_name": "v1.5.0", "html_url": "https://github.com/ikev2-tools/ikev2-fortigate-client/releases/tag/v1.5.0",
              "assets": [
                { "name": "FortiVpnClient-1.5.0-windows-portable.zip", "browser_download_url": "{{Download}}v1.5.0/FortiVpnClient-1.5.0-windows-portable.zip", "size": 50000000 },
                { "name": "SHA256SUMS.txt", "browser_download_url": "{{Download}}v1.5.0/SHA256SUMS.txt", "size": 600 } ] }
            """;
        var info = UpdateChecker.ParseRelease(json, new Version(1, 4, 0))!;
        Assert.Null(UpdateInstaller.SelectAssets(info, UpdatePackage.Installer));
    }

    // ------------------------------------------------------------------ archive de la version installable

    private string MakeZip(params (string Name, string Content)[] entries)
    {
        string path = Path.Combine(_root, Guid.NewGuid().ToString("N") + ".zip");
        using var zip = ZipFile.Open(path, ZipArchiveMode.Create);
        foreach (var (name, content) in entries)
        {
            var e = zip.CreateEntry(name);
            if (name.EndsWith('/') || name.EndsWith('\\')) continue;
            using var w = new StreamWriter(e.Open());
            w.Write(content);
        }
        return path;
    }

    private static readonly (string, string)[] Installable =
    {
        ("D3DCompiler_47_cor3.dll", "d3d"), ("FortiVpnClient.exe", "app"), ("FortiVpnClient.Service.exe", "svc"),
        ("install.ps1", "script"), ("wintun.dll", "wintun")
    };

    [Fact]
    public void Archive_installable_decompressee_sans_le_script()
    {
        string dest = Dir("out");
        var files = UpdateInstaller.ExtractInstaller(MakeZip(Installable), dest);
        Assert.Equal(new[] { "D3DCompiler_47_cor3.dll", "FortiVpnClient.exe", "FortiVpnClient.Service.exe", "wintun.dll" }, files);
        Assert.False(File.Exists(Path.Combine(dest, "install.ps1")));
        Assert.Equal("svc", File.ReadAllText(Path.Combine(dest, "FortiVpnClient.Service.exe")));
    }

    [Theory]
    [InlineData("fr/")]
    [InlineData("fr/FortiVpnClient.resources.dll")]
    [InlineData("fr\\FortiVpnClient.resources.dll")]   // séparateur de Compress-Archive (Windows PowerShell 5.1)
    [InlineData("runtimes/win-x64/native/x.dll")]
    public void Sous_dossiers_toleres_mais_pas_installes(string entry)
    {
        string dest = Dir("out");
        var files = UpdateInstaller.ExtractInstaller(MakeZip(Installable.Append((entry, "x")).ToArray()), dest);
        Assert.Equal(4, files.Count);
        Assert.Empty(Directory.GetDirectories(dest));
        Assert.Equal(4, Directory.GetFiles(dest).Length);
    }

    [Theory]
    [InlineData("../evil.dll")]
    [InlineData("..\\evil.dll")]
    [InlineData("fr/../../evil.dll")]
    [InlineData("/etc/evil.dll")]
    [InlineData("\\evil.dll")]
    [InlineData("C:/Windows/evil.dll")]
    [InlineData("C:evil.dll")]
    [InlineData("fr//x.dll")]
    [InlineData("fr/x.dll:flux")]
    [InlineData("wintun.dll:flux")]
    [InlineData("fr/CON/x.dll")]
    [InlineData("AUX.dll")]
    [InlineData("fr./x.dll")]
    [InlineData("a/b/c/d/e/f/g/h/i.dll")]   // trop profond
    [InlineData("FortiVpnClient.exe.old")]
    [InlineData("wintun.dll.rollback")]
    public void Archive_installable_avec_element_dangereux_refusee(string bad)
    {
        string dest = Dir("out");
        Assert.Throws<UpdateInstallException>(() => UpdateInstaller.ExtractInstaller(MakeZip(Installable.Append((bad, "x")).ToArray()), dest));
        Assert.Empty(Directory.EnumerateFileSystemEntries(dest));   // rien écrit
        Assert.False(File.Exists(Path.Combine(_root, "evil.dll")));
    }

    [Theory]
    [InlineData("FortiVpnClient.exe")]
    [InlineData("FortiVpnClient.Service.exe")]
    [InlineData("wintun.dll")]
    public void Archive_installable_incomplete_refusee(string missing)
    {
        var entries = Installable.Where(e => e.Item1 != missing).ToArray();
        Assert.Throws<UpdateInstallException>(() => UpdateInstaller.ExtractInstaller(MakeZip(entries), Dir("out")));
    }

    [Fact]
    public void Archive_installable_avec_doublon_refusee()
    {
        Assert.Throws<UpdateInstallException>(() =>
            UpdateInstaller.ExtractInstaller(MakeZip(Installable.Append(("WINTUN.DLL", "autre")).ToArray()), Dir("out")));
        Assert.Throws<UpdateInstallException>(() =>
            UpdateInstaller.ExtractInstaller(MakeZip(Installable.Append(("fr/a.dll", "1")).Append(("fr\\A.dll", "2")).ToArray()), Dir("out2")));
    }

    [Fact]
    public void Archive_installable_avec_trop_d_elements_refusee()
    {
        var many = Installable.Concat(Enumerable.Range(0, UpdateInstaller.MaxInstallerEntries).Select(i => ($"f{i}.txt", "x"))).ToArray();
        Assert.Throws<UpdateInstallException>(() => UpdateInstaller.ExtractInstaller(MakeZip(many), Dir("out")));
    }

    [Fact]
    public void Archive_portable_toujours_plate()
    {
        // La version portable n'accepte toujours aucun dossier
        Assert.Throws<UpdateInstallException>(() =>
            UpdateInstaller.ExtractFlat(MakeZip(("FortiVpnClient.exe", "a"), ("fr/", "")), Dir("out")));
    }

    [Theory]
    [InlineData("a.dll", new[] { "a.dll" }, false)]
    [InlineData("fr/a.dll", new[] { "fr", "a.dll" }, false)]
    [InlineData("fr\\a.dll", new[] { "fr", "a.dll" }, false)]
    [InlineData("fr/", new[] { "fr" }, true)]
    public void Chemins_d_elements_acceptes(string name, string[] parts, bool folder)
    {
        Assert.Equal(parts, UpdateInstaller.SplitEntryPath(name, out bool isFolder));
        Assert.Equal(folder, isFolder);
    }

    [Fact]
    public void Liste_des_fichiers_a_installer()
    {
        string files = Dir("files");
        foreach (var (name, content) in Installable) File.WriteAllText(Path.Combine(files, name), content);
        Directory.CreateDirectory(Path.Combine(files, "sous-dossier"));
        Assert.Equal(new[] { "D3DCompiler_47_cor3.dll", "FortiVpnClient.exe", "FortiVpnClient.Service.exe", "wintun.dll" },
            UpdateInstaller.ListInstallableFiles(files));
    }

    // ------------------------------------------------------------------ arguments de l'assistant

    private const string Staging = @"C:\Windows\SystemTemp\FortiVpnClient-update-0123456789abcdef0123456789abcdef";
    private const string Helper = Staging + @"\helper\FortiVpnClient.Service.exe";
    private const string Files = Staging + @"\files";
    private const string Install = @"C:\Program Files\FortiVpnClient";

    [Fact]
    public void Arguments_construits_puis_relus()
    {
        var args = InstalledUpdate.BuildApplyArguments(Files, Install, 4242, new Version(1, 5, 0));
        var a = InstalledUpdate.ParseApplyArguments(args, Helper, out string error);
        Assert.NotNull(a);
        Assert.Equal("", error);
        Assert.Equal(Files, a!.FilesDirectory);
        Assert.Equal(Install, a.InstallDirectory);
        Assert.Equal(4242, a.ServicePid);
        Assert.Equal(new Version(1, 5, 0), a.Version);
    }

    public static IEnumerable<object[]> BadArguments() => new[]
    {
        new object[] { new[] { "--apply-update", Files, Install, "1" } },                                     // il manque la version
        new object[] { new[] { "--apply-update", Files, Install, "1", "1.5.0", "x" } },                       // en trop
        new object[] { new[] { "--other", Files, Install, "1", "1.5.0" } },
        new object[] { new[] { "--apply-update", @"files", Install, "1", "1.5.0" } },                         // relatif
        new object[] { new[] { "--apply-update", Staging + @"\helper\..\files", Install, "1", "1.5.0" } },     // « .. »
        new object[] { new[] { "--apply-update", @"\\server\share\files", Install, "1", "1.5.0" } },          // réseau
        new object[] { new[] { "--apply-update", @"C:\Users\Public\files", Install, "1", "1.5.0" } },         // pas le dossier de l'assistant
        new object[] { new[] { "--apply-update", Staging + @"\other", Install, "1", "1.5.0" } },
        new object[] { new[] { "--apply-update", Files, @"C:\Program Files\FortiVpnClient:ads", "1", "1.5.0" } },
        new object[] { new[] { "--apply-update", Files, @"Program Files\FortiVpnClient", "1", "1.5.0" } },
        new object[] { new[] { "--apply-update", Files, Staging, "1", "1.5.0" } },                            // installation dans le dossier temporaire
        new object[] { new[] { "--apply-update", Files, Staging + @"\x", "1", "1.5.0" } },
        new object[] { new[] { "--apply-update", Files, @"C:\", "1", "1.5.0" } },                             // dossier temporaire dans l'installation
        new object[] { new[] { "--apply-update", Files, Install, "0", "1.5.0" } },
        new object[] { new[] { "--apply-update", Files, Install, "-4", "1.5.0" } },
        new object[] { new[] { "--apply-update", Files, Install, "12x", "1.5.0" } },
        new object[] { new[] { "--apply-update", Files, Install, "1", "v1.5.0" } },
        new object[] { new[] { "--apply-update", Files, Install, "1", "1.5" } },
        new object[] { new[] { "--apply-update", Files, Install, "1", "1.5.0-beta" } },
    };

    [Theory]
    [MemberData(nameof(BadArguments))]
    public void Arguments_refuses(string[] args)
    {
        Assert.Null(InstalledUpdate.ParseApplyArguments(args, Helper, out string error));
        Assert.NotEmpty(error);
    }

    [Theory]
    [InlineData(@"C:\Windows\SystemTemp\x\FortiVpnClient.Service.exe")]   // assistant hors d'un dossier « helper »
    [InlineData(@"FortiVpnClient.Service.exe")]
    public void Assistant_mal_place_refuse(string helper) =>
        Assert.Null(InstalledUpdate.ParseApplyArguments(InstalledUpdate.BuildApplyArguments(Files, Install, 1, new Version(1, 5, 0)), helper, out _));

    [Theory]
    [InlineData(@"C:\Program Files\FortiVpnClient", true)]
    [InlineData(@"C:\Program Files\FortiVpnClient\", true)]
    [InlineData(@"D:\a", true)]
    [InlineData(@"C:\Program Files\.\FortiVpnClient", false)]
    [InlineData(@"C:\Program Files\..\FortiVpnClient", false)]
    [InlineData(@"C:\Program Files\\FortiVpnClient", false)]
    [InlineData(@"C:/Program Files/FortiVpnClient", false)]
    [InlineData(@"C:\a.\b", false)]
    [InlineData(@"C:\a \b", false)]
    [InlineData(@"\\?\C:\a", false)]
    [InlineData(@"\\server\share", false)]
    [InlineData(@"C:a", false)]
    [InlineData(@"C:\a""b", false)]
    [InlineData(@"", false)]
    [InlineData(null, false)]
    public void Chemins_absolus_propres(string? path, bool ok) => Assert.Equal(ok, InstalledUpdate.IsCleanAbsolutePath(path));

    // ------------------------------------------------------------------ fichier de résultat

    [Theory]
    [InlineData(UpdateOutcome.Succeeded, "")]
    [InlineData(UpdateOutcome.Pending, "")]
    [InlineData(UpdateOutcome.Failed, "le service ne démarre pas")]
    public void Resultat_ecrit_puis_relu(UpdateOutcome outcome, string message)
    {
        var r = new UpdateResult(outcome, new Version(1, 5, 0), message);
        Assert.Equal(r, InstalledUpdate.ParseResult(InstalledUpdate.FormatResult(r)));
    }

    [Fact]
    public void Message_du_resultat_sur_une_ligne()
    {
        var r = new UpdateResult(UpdateOutcome.Failed, new Version(1, 5, 0), "ligne 1\r\nSucceeded\n" + new string('x', 2000));
        var back = InstalledUpdate.ParseResult(InstalledUpdate.FormatResult(r))!;
        Assert.Equal(UpdateOutcome.Failed, back.Outcome);
        Assert.DoesNotContain('\n', back.Message);
        Assert.True(back.Message.Length <= 600);
    }

    [Theory]
    [InlineData("")]
    [InlineData("Succeeded")]
    [InlineData("succeeded\n1.5.0\n")]
    [InlineData("42\n1.5.0\n")]
    [InlineData("Succeeded\nv1.5.0\n")]
    [InlineData("Succeeded\n1.5\n")]
    [InlineData("Whatever\n1.5.0\n")]
    public void Resultat_illisible(string text) => Assert.Null(InstalledUpdate.ParseResult(text));

    // ------------------------------------------------------------------ échange de fichiers et retour arrière

    private static void Write(string dir, string name, string content) => File.WriteAllText(Path.Combine(dir, name), content);
    private static string Read(string dir, string name) => File.ReadAllText(Path.Combine(dir, name));

    [Fact]
    public void Echange_puis_retour_arriere()
    {
        string app = Dir("app"), src = Dir("src");
        Write(app, "FortiVpnClient.exe", "v1");
        Write(app, "FortiVpnClient.Service.exe", "s1");
        Write(src, "FortiVpnClient.exe", "v2");
        Write(src, "FortiVpnClient.Service.exe", "s2");
        Write(src, "nouveau.dll", "n2");

        var swap = UpdateInstaller.SwapIn(src, app, new[] { "FortiVpnClient.exe", "FortiVpnClient.Service.exe", "nouveau.dll" });
        Assert.Equal("v2", Read(app, "FortiVpnClient.exe"));
        Assert.Equal("s1", Read(app, "FortiVpnClient.Service.exe.old"));   // gardé pour le retour arrière

        swap.Rollback();
        Assert.Equal("v1", Read(app, "FortiVpnClient.exe"));
        Assert.Equal("s1", Read(app, "FortiVpnClient.Service.exe"));
        Assert.Equal(new[] { "FortiVpnClient.Service.exe", "FortiVpnClient.exe" },
            Directory.GetFiles(app).Select(Path.GetFileName).OrderBy(n => n, StringComparer.Ordinal));
        Assert.Throws<InvalidOperationException>(() => swap.Rollback());
    }

    [Fact]
    public void Retour_arriere_avec_le_nouveau_programme_en_cours()
    {
        string app = Dir("app"), src = Dir("src");
        Write(app, "FortiVpnClient.exe", "v1");
        Write(src, "FortiVpnClient.exe", "v2");
        var swap = UpdateInstaller.SwapIn(src, app, new[] { "FortiVpnClient.exe" });

        // La nouvelle application déjà relancée : fichier ouvert (renommage permis, remplacement direct impossible)
        using (new FileStream(Path.Combine(app, "FortiVpnClient.exe"), FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
            swap.Rollback();

        Assert.Equal("v1", Read(app, "FortiVpnClient.exe"));
        UpdateInstaller.CleanupLeftovers(app);
        Assert.Equal(new[] { "FortiVpnClient.exe" }, Directory.GetFiles(app).Select(Path.GetFileName));
    }

    [Fact]
    public void Validation_supprime_les_anciens_fichiers()
    {
        string app = Dir("app"), src = Dir("src");
        Write(app, "FortiVpnClient.exe", "v1");
        Write(src, "FortiVpnClient.exe", "v2");
        var swap = UpdateInstaller.SwapIn(src, app, new[] { "FortiVpnClient.exe" });
        swap.Commit();
        Assert.Equal(new[] { "FortiVpnClient.exe" }, Directory.GetFiles(app).Select(Path.GetFileName));
        Assert.Throws<InvalidOperationException>(() => swap.Rollback());
    }

    [Fact]
    public void Nettoyage_des_restes_de_retour_arriere()
    {
        string app = Dir("app");
        Write(app, "wintun.dll", "w");
        Write(app, "wintun.dll.rollback", "r");
        Write(app, "autre.rollback", "à moi");   // pas de « autre » : gardé
        Assert.Equal(1, UpdateInstaller.CleanupLeftovers(app));
        Assert.True(File.Exists(Path.Combine(app, "autre.rollback")));
    }

    [Fact]
    public void Nettoyage_des_vieux_dossiers_temporaires()
    {
        string tmp = Dir("tmp");
        string old = Dir("tmp", "FortiVpnClient-update-" + new string('a', 32));
        string recent = Dir("tmp", "FortiVpnClient-update-" + new string('b', 32));
        string other = Dir("tmp", "FortiVpnClient-update-pas-a-nous");
        File.WriteAllText(Path.Combine(old, "x"), "x");
        Directory.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddHours(-2));
        Directory.SetLastWriteTimeUtc(other, DateTime.UtcNow.AddHours(-2));

        Assert.Equal(1, UpdateInstaller.CleanupStaleStaging(TimeSpan.FromMinutes(30), tmp, isTrusted: _ => true));
        Assert.False(Directory.Exists(old));
        Assert.True(Directory.Exists(recent));
        Assert.True(Directory.Exists(other));
    }

    [Fact]
    public void Dossier_temporaire_cree_par_un_utilisateur_jamais_efface_par_defaut()
    {
        if (!OperatingSystem.IsWindows()) return;
        // Créé par le compte des tests (droits hérités, propriétaire non administrateur) : un utilisateur a pu le
        // préparer dans C:\Windows\Temp, le service ne doit pas y toucher
        string tmp = Dir("tmp-untrusted");
        string planted = Dir("tmp-untrusted", "FortiVpnClient-update-" + new string('c', 32));
        Directory.SetLastWriteTimeUtc(planted, DateTime.UtcNow.AddHours(-2));

        Assert.Equal(0, UpdateInstaller.CleanupStaleStaging(TimeSpan.FromMinutes(30), tmp));
        Assert.True(Directory.Exists(planted));
        Assert.False(UpdateInstaller.IsTrustedStagingDirectory(new DirectoryInfo(planted)));
    }

    [Fact]
    public void Effacement_sans_suivre_les_liens_a_toutes_les_profondeurs()
    {
        string outside = Dir("dehors");
        Write(outside, "precieux.txt", "à garder");
        string tree = Dir("arbre", "a", "b");
        Write(tree, "x.txt", "x");
        File.SetAttributes(Path.Combine(tree, "x.txt"), FileAttributes.ReadOnly);
        string root = Path.Combine(_root, "arbre");

        // Jonction (Windows, possible sans droits) ou lien symbolique (Linux) au fond de l'arbre, vers « dehors »
        string link = Path.Combine(tree, "lien");
        bool linked = TryCreateDirectoryLink(link, outside);

        UpdateInstaller.DeleteTreeNoFollow(root);

        Assert.False(Directory.Exists(root));
        Assert.True(File.Exists(Path.Combine(outside, "precieux.txt")));   // cible du lien intacte
        if (!linked) return;   // lien impossible à créer ici : seul l'effacement simple est vérifié
        Assert.Equal("à garder", File.ReadAllText(Path.Combine(outside, "precieux.txt")));
    }

    private static bool TryCreateDirectoryLink(string link, string target)
    {
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                Directory.CreateSymbolicLink(link, target);
                return true;
            }
            var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var a in new[] { "/c", "mklink", "/J", link, target }) psi.ArgumentList.Add(a);
            using var p = System.Diagnostics.Process.Start(psi)!;
            p.WaitForExit(10_000);
            return p.ExitCode == 0 && new DirectoryInfo(link).LinkTarget is not null;
        }
        catch (Exception) { return false; }
    }

    // ------------------------------------------------------------------ assistant (service simulé)

    private sealed class FakeService : IServiceControl
    {
        public List<string> Calls { get; } = new();
        public bool FailStop { get; init; }
        public int FailStartCount { get; set; }      // nombre de démarrages qui échouent
        public bool DiesAfterStart { get; set; }     // démarre puis s'arrête aussitôt (une fois)
        public bool Running { get; private set; } = true;
        public Action? OnStart { get; init; }

        public void Stop(TimeSpan timeout)
        {
            Calls.Add("stop");
            if (FailStop) throw new InvalidOperationException("refus du gestionnaire de services");
            Running = false;
        }

        public void Start(TimeSpan timeout)
        {
            Calls.Add("start");
            OnStart?.Invoke();
            if (FailStartCount > 0)
            {
                FailStartCount--;
                throw new InvalidOperationException("démarrage impossible");
            }
            Running = true;
        }

        public bool IsRunning()
        {
            if (DiesAfterStart && Running)
            {
                DiesAfterStart = false;
                Running = false;
            }
            return Running;
        }

        public bool WaitForProcessExit(int pid, TimeSpan timeout)
        {
            Calls.Add("wait");
            return true;
        }
    }

    private sealed class MemoryJournal : IUpdateJournal
    {
        public List<string> Lines { get; } = new();
        public List<UpdateResult> Results { get; } = new();
        public void Log(string line) => Lines.Add(line);
        public void WriteResult(UpdateResult result) => Results.Add(result);
    }

    private (ApplyArguments Args, string App, string Files) Prepare()
    {
        string app = Dir("Program Files", "FortiVpnClient");
        string files = Dir("staging", "files");
        foreach (var (n, c) in new[] { ("FortiVpnClient.exe", "app1"), ("FortiVpnClient.Service.exe", "svc1"), ("wintun.dll", "w1") })
            Write(app, n, c);
        foreach (var (n, c) in new[] { ("FortiVpnClient.exe", "app2"), ("FortiVpnClient.Service.exe", "svc2"), ("wintun.dll", "w2"), ("nouveau.dll", "n2") })
            Write(files, n, c);
        return (new ApplyArguments(files, app, 1234, new Version(1, 5, 0)), app, files);
    }

    [Fact]
    public void Assistant_installe_et_redemarre()
    {
        var (a, app, files) = Prepare();
        var service = new FakeService();
        var journal = new MemoryJournal();

        Assert.True(UpdateApplier.Run(a, service, journal, TimeSpan.Zero, verifyVersions: false));

        Assert.Equal(new[] { "stop", "wait", "start" }, service.Calls);
        Assert.Equal("app2", Read(app, "FortiVpnClient.exe"));
        Assert.Equal("svc2", Read(app, "FortiVpnClient.Service.exe"));
        Assert.Equal("n2", Read(app, "nouveau.dll"));
        Assert.Empty(Directory.GetFiles(app, "*.old"));
        Assert.Equal(new[] { UpdateOutcome.Pending, UpdateOutcome.Succeeded }, journal.Results.Select(r => r.Outcome));
        Assert.False(Directory.Exists(files));   // fichiers téléchargés supprimés
    }

    [Fact]
    public void Pendant_le_demarrage_les_anciens_fichiers_restent_disponibles()
    {
        var (a, app, _) = Prepare();
        bool oldPresent = false;
        var service = new FakeService { OnStart = () => oldPresent = File.Exists(Path.Combine(app, "FortiVpnClient.Service.exe.old")) };
        Assert.True(UpdateApplier.Run(a, service, new MemoryJournal(), TimeSpan.Zero, verifyVersions: false));
        Assert.True(oldPresent);
    }

    [Fact]
    public void Arret_impossible_rien_ne_change()
    {
        var (a, app, _) = Prepare();
        var service = new FakeService { FailStop = true };
        var journal = new MemoryJournal();

        Assert.False(UpdateApplier.Run(a, service, journal, TimeSpan.Zero, verifyVersions: false));

        Assert.Equal("svc1", Read(app, "FortiVpnClient.Service.exe"));
        Assert.Equal(new[] { "stop", "start" }, service.Calls);   // remis en route s'il s'était arrêté quand même
        Assert.Equal(UpdateOutcome.Failed, Assert.Single(journal.Results).Outcome);
    }

    [Fact]
    public void Nouveau_service_qui_ne_demarre_pas_retour_a_l_ancienne_version()
    {
        var (a, app, _) = Prepare();
        var service = new FakeService { FailStartCount = 1 };
        var journal = new MemoryJournal();

        Assert.False(UpdateApplier.Run(a, service, journal, TimeSpan.Zero, verifyVersions: false));

        Assert.Equal(new[] { "stop", "wait", "start", "stop", "start" }, service.Calls);
        Assert.Equal("app1", Read(app, "FortiVpnClient.exe"));
        Assert.Equal("svc1", Read(app, "FortiVpnClient.Service.exe"));
        Assert.Equal("w1", Read(app, "wintun.dll"));
        Assert.False(File.Exists(Path.Combine(app, "nouveau.dll")));
        Assert.Equal(new[] { UpdateOutcome.Pending, UpdateOutcome.Failed }, journal.Results.Select(r => r.Outcome));
        Assert.True(service.Running);   // ancien service redémarré
    }

    [Fact]
    public void Nouveau_service_qui_s_arrete_aussitot_retour_a_l_ancienne_version()
    {
        var (a, app, _) = Prepare();
        var service = new FakeService { DiesAfterStart = true };
        Assert.False(UpdateApplier.Run(a, service, new MemoryJournal(), TimeSpan.Zero, verifyVersions: false));
        Assert.Equal("svc1", Read(app, "FortiVpnClient.Service.exe"));
        Assert.True(service.Running);
    }

    [Fact]
    public void Remplacement_impossible_tout_est_remis_et_le_service_redemarre()
    {
        var (a, app, _) = Prepare();
        var service = new FakeService();
        var journal = new MemoryJournal();
        // wintun.dll verrouillée sans partage : son renommage échoue
        using (new FileStream(Path.Combine(app, "wintun.dll"), FileMode.Open, FileAccess.Read, FileShare.Read))
            Assert.False(UpdateApplier.Run(a, service, journal, TimeSpan.Zero, verifyVersions: false));

        Assert.Equal("app1", Read(app, "FortiVpnClient.exe"));
        Assert.Equal("svc1", Read(app, "FortiVpnClient.Service.exe"));
        Assert.Equal(new[] { "stop", "wait", "start" }, service.Calls);
        Assert.Equal(UpdateOutcome.Failed, Assert.Single(journal.Results).Outcome);
    }

    [Theory]
    [InlineData("FortiVpnClient.Service.exe")]
    [InlineData("wintun.dll")]
    public void Fichiers_telecharges_incomplets_le_service_n_est_pas_arrete(string missing)
    {
        var (a, app, files) = Prepare();
        File.Delete(Path.Combine(files, missing));
        var service = new FakeService();
        Assert.False(UpdateApplier.Run(a, service, new MemoryJournal(), TimeSpan.Zero, verifyVersions: false));
        Assert.Empty(service.Calls);
        Assert.Equal("svc1", Read(app, "FortiVpnClient.Service.exe"));
    }

    [Fact]
    public void Dossier_d_installation_sans_service_refuse()
    {
        var (a, app, _) = Prepare();
        File.Delete(Path.Combine(app, "FortiVpnClient.Service.exe"));
        var service = new FakeService();
        Assert.False(UpdateApplier.Run(a, service, new MemoryJournal(), TimeSpan.Zero, verifyVersions: false));
        Assert.Empty(service.Calls);
        Assert.False(File.Exists(Path.Combine(app, "FortiVpnClient.Service.exe")));
    }
}
