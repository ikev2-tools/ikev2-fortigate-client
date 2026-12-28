using System.Text.Json;
using FortiVpnClient.Core.Ipc;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Ipc;

// Linux : connexion partagée (sans propriétaire) incomplète. Un utilisateur qui ne peut pas la modifier saisit ce qui
// manque pour une connexion seulement : le service ne s'en sert que pour compléter son coffre, sans rien enregistrer.
// Le coffre du service est remplacé par un faux coffre en mémoire (aucune écriture possible).
public class OneTimeSecretsTests
{
    private const string Alice = "uid:1000";
    private const string Bob = "uid:1001";

    private sealed class NoListener : IIpcListener
    {
        public string Description => "test";
        public Task<IpcConnection> AcceptAsync(Action<string> refused, CancellationToken ct) => throw new NotSupportedException();   // hôte jamais démarré
        public void Dispose() { }
    }

    // Faux coffre : profil relu en copie à chaque fois (comme ProfileStore), secrets éventuels
    private sealed class FakeVault
    {
        public VpnProfile Stored = new() { Name = "Site", Server = "192.0.2.1", Identity = "", Owner = null };
        public byte[]? Psk, Password;

        public VpnHost Host(List<string> logs, bool managesProfiles = true) =>
            new(new NoListener(), l => { lock (logs) logs.Add(l); }, managesProfiles)
            {
                VaultProfile = id => id == Stored.Id ? JsonSerializer.Deserialize<VpnProfile>(JsonSerializer.Serialize(Stored)) : null,
                VaultPsk = _ => Psk?.ToArray(),
                VaultPassword = _ => Password?.ToArray()
            };
    }

    private static IpcRequest Connect(Guid id, string? identity, byte[]? psk, byte[]? pwd) =>
        new() { Command = IpcCommand.Connect, ProfileId = id, Identity = identity, Psk = psk, PasswordUtf16 = pwd };

    [Fact]
    public void Missing_Parts_Are_Filled_For_This_Connection_Only()
    {
        var vault = new FakeVault();
        var logs = new List<string>();
        var host = vault.Host(logs);
        byte[] psk = { 1, 2, 3 }, pwd = { 4, 0, 5, 0 };
        var r = Connect(vault.Stored.Id, "  alice  ", psk, pwd);

        var profile = host.ResolveProfile(false, Alice, r, out var usedPsk, out var usedPwd);

        Assert.NotNull(profile);
        Assert.Equal("alice", profile!.Identity);
        Assert.Equal(new byte[] { 1, 2, 3 }, usedPsk);
        Assert.Equal(new byte[] { 4, 0, 5, 0 }, usedPwd);
        Assert.Equal("", vault.Stored.Identity);        // rien d'enregistré
        Assert.Null(vault.Stored.Owner);
        Assert.Null(r.Psk);                              // la requête ne garde rien
        Assert.Null(r.PasswordUtf16);
        Assert.Null(r.Identity);
        lock (logs)
        {
            Assert.Contains(logs, l => l.Contains("non enregistrés") || l.Contains("not saved"));
            Assert.DoesNotContain(logs, l => l.Contains("alice"));   // ni identifiant ni secret dans le journal
        }
    }

    [Fact]
    public void Stored_Secrets_And_Identity_Always_Win()
    {
        var vault = new FakeVault { Psk = new byte[] { 9, 9 }, Password = new byte[] { 8, 0 } };
        vault.Stored.Identity = "root-set";
        var host = vault.Host(new List<string>());
        byte[] psk = { 1, 2, 3 }, pwd = { 4, 0 };

        var profile = host.ResolveProfile(false, Alice, Connect(vault.Stored.Id, "mallory", psk, pwd), out var usedPsk, out var usedPwd);

        Assert.Equal("root-set", profile!.Identity);
        Assert.Equal(new byte[] { 9, 9 }, usedPsk);
        Assert.Equal(new byte[] { 8, 0 }, usedPwd);
        Assert.Equal(new byte[3], psk);   // saisies inutilisées : effacées
        Assert.Equal(new byte[2], pwd);
    }

    [Fact]
    public void Only_The_Missing_Part_Is_Taken()
    {
        var vault = new FakeVault { Psk = new byte[] { 9, 9 } };
        vault.Stored.Identity = "alice";
        var host = vault.Host(new List<string>());
        byte[] psk = { 1 }, pwd = { 4, 0 };

        var profile = host.ResolveProfile(false, Alice, Connect(vault.Stored.Id, null, psk, pwd), out var usedPsk, out var usedPwd);

        Assert.NotNull(profile);
        Assert.Equal(new byte[] { 9, 9 }, usedPsk);    // PSK du coffre
        Assert.Same(pwd, usedPwd);                    // mot de passe saisi, passé tel quel à la session
        Assert.Equal(new byte[1], psk);
    }

    [Fact]
    public void Still_Missing_Or_Invalid_Identity_Is_Refused()
    {
        var vault = new FakeVault();
        var host = vault.Host(new List<string>());

        // Rien de saisi : refus (comme avant)
        Assert.Null(host.ResolveProfile(false, Alice, Connect(vault.Stored.Id, null, null, null), out var p1, out var w1));
        Assert.Null(p1);
        Assert.Null(w1);

        // Identifiant non ASCII : refus, secrets saisis effacés
        byte[] psk = { 1 }, pwd = { 2, 0 };
        Assert.Null(host.ResolveProfile(false, Alice, Connect(vault.Stored.Id, "alïce", psk, pwd), out var p2, out var w2));
        Assert.Null(p2);
        Assert.Null(w2);
        Assert.Equal(new byte[1], psk);
        Assert.Equal(new byte[2], pwd);
    }

    [Fact]
    public void Stored_Password_Is_Never_Paired_With_A_Given_Identity()
    {
        var vault = new FakeVault { Psk = new byte[] { 9 }, Password = new byte[] { 7, 0 } };   // identifiant vide
        var host = vault.Host(new List<string>());
        byte[] pwd = { 2, 0 };

        Assert.Null(host.ResolveProfile(false, Alice, Connect(vault.Stored.Id, "alice", null, pwd), out var p, out var w));
        Assert.Null(p);
        Assert.Null(w);
        Assert.Equal(new byte[2], pwd);   // saisie effacée
    }

    [Fact]
    public void Stored_Password_Is_Never_Paired_With_A_Given_Psk()
    {
        // Mot de passe enregistré (par root), PSK absente : celui qui fournit la PSK pourrait recevoir l'échange du
        // mot de passe enregistré (faux FortiGate). Refus, saisies effacées, rien de renvoyé.
        var vault = new FakeVault { Password = new byte[] { 7, 0 } };
        vault.Stored.Identity = "root-set";
        var logs = new List<string>();
        var host = vault.Host(logs);
        byte[] psk = { 1, 2 };

        Assert.Null(host.ResolveProfile(false, Alice, Connect(vault.Stored.Id, null, psk, null), out var usedPsk, out var usedPwd));
        Assert.Null(usedPsk);
        Assert.Null(usedPwd);
        Assert.Equal(new byte[2], psk);
        lock (logs) Assert.Contains(logs, l => l.Contains("sudo fortivpn edit"));
    }

    [Fact]
    public void Stored_Psk_With_A_Given_Password_Is_Allowed()
    {
        // L'inverse reste possible : l'utilisateur donne son propre mot de passe
        var vault = new FakeVault { Psk = new byte[] { 9 } };
        vault.Stored.Identity = "alice";
        var host = vault.Host(new List<string>());
        byte[] pwd = { 4, 0 };

        var profile = host.ResolveProfile(false, Alice, Connect(vault.Stored.Id, null, null, pwd), out var usedPsk, out var usedPwd);

        Assert.NotNull(profile);
        Assert.Equal(new byte[] { 9 }, usedPsk);
        Assert.Same(pwd, usedPwd);
    }

    [Fact]
    public void Connection_Of_Another_Account_Is_Still_Refused()
    {
        var vault = new FakeVault();
        vault.Stored.Owner = Bob;
        var host = vault.Host(new List<string>());
        byte[] psk = { 1 }, pwd = { 2, 0 };

        Assert.Null(host.ResolveProfile(false, Alice, Connect(vault.Stored.Id, "alice", psk, pwd), out var usedPsk, out var usedPwd));
        Assert.Null(usedPsk);
        Assert.Null(usedPwd);
        Assert.Equal(new byte[1], psk);
        Assert.Equal(new byte[2], pwd);
    }

    [Fact]
    public void Windows_Mode_Is_Unchanged()
    {
        var vault = new FakeVault();
        var host = vault.Host(new List<string>(), managesProfiles: false);
        var sent = new VpnProfile { Name = "W", Server = "192.0.2.9", Identity = "bob", Owner = "forged" };
        byte[] psk = { 1 }, pwd = { 2, 0 };
        var r = new IpcRequest { Command = IpcCommand.Connect, Profile = sent, Psk = psk, PasswordUtf16 = pwd, Identity = "other" };

        var profile = host.ResolveProfile(false, Alice, r, out var usedPsk, out var usedPwd);

        Assert.Same(sent, profile);
        Assert.Equal("bob", profile!.Identity);   // l'identifiant ponctuel ne sert pas sous Windows
        Assert.Null(profile.Owner);
        Assert.Same(psk, usedPsk);
        Assert.Same(pwd, usedPwd);
    }

    [Fact]
    public void Profile_List_Read_Only_Depends_On_Vault()
    {
        var shared = new VpnProfile { Name = "Shared", Owner = null };
        var mine = new VpnProfile { Name = "Mine", Owner = Alice };
        var bobs = new VpnProfile { Name = "Bob", Owner = Bob };
        var all = new[] { shared, mine, bobs };

        // Windows (coffre par utilisateur) : une connexion partagée reste en lecture seule pour un utilisateur
        Assert.Equal(new[] { shared.Id }, VpnHost.ReadOnlyFor(false, Alice, managesProfiles: false, all));
        // Linux (coffre du service) : un membre du groupe peut gérer les connexions partagées → aucune en lecture seule
        Assert.Empty(VpnHost.ReadOnlyFor(false, Alice, managesProfiles: true, all));
        // administrateur : tout modifiable
        Assert.Empty(VpnHost.ReadOnlyFor(true, "uid:0", managesProfiles: true, all));
    }

    [Fact]
    public void Old_Applications_Ignore_The_New_Fields()
    {
        // Un client ou un service d'avant ce changement relit les messages sans erreur (champs inconnus ignorés)
        var json = """{"Kind":"Profiles","Profiles":[],"ReadOnlyProfiles":["6d3c3b0e-8a7e-4f57-9a55-1f7d2b0c4e11"],"Unknown":1}""";
        var e = JsonSerializer.Deserialize<IpcEvent>(json, new JsonSerializerOptions { Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } });
        Assert.Single(e!.ReadOnlyProfiles!);
        var r = JsonSerializer.Deserialize<IpcRequest>("""{"Command":0,"Identity":"alice","Future":true}""");
        Assert.Equal("alice", r!.Identity);
    }
}
