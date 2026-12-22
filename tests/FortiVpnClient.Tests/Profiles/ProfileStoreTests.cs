using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Profiles;

// Modification d'une connexion vers un autre serveur ou un autre identifiant : les anciens secrets ne doivent jamais
// rester rattachés à la nouvelle cible, même si l'enregistrement s'arrête au milieu. Faux coffre en mémoire
// (le coffre réel du compte n'est pas touché).
public class ProfileStoreTests
{
    private sealed class MemoryVault : ProfileStore.IVault
    {
        public readonly Dictionary<string, byte[]> Entries = new();
        public readonly List<string> Operations = new();
        public string? FailOnWritePrefix;   // simule un arrêt brutal à cette écriture
        public int ForgottenPins;

        public List<string> ListTargets(string prefix) => Entries.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).ToList();
        public byte[]? Read(string target) => Entries.TryGetValue(target, out var v) ? v.ToArray() : null;
        public bool Exists(string target) => Entries.ContainsKey(target);

        public void Write(string target, string userName, ReadOnlySpan<byte> secret)
        {
            if (FailOnWritePrefix is not null && target.StartsWith(FailOnWritePrefix, StringComparison.Ordinal))
                throw new IOException("arrêt simulé");
            Operations.Add("write " + target.Split(':')[1]);
            Entries[target] = secret.ToArray();
        }

        public void Delete(string target)
        {
            Operations.Add("delete " + target.Split(':')[1]);
            Entries.Remove(target);
        }

        public void ForgetServerPin(Guid profileId) => ForgottenPins++;
    }

    private static (MemoryVault Vault, VpnProfile Profile) Stored()
    {
        var vault = new MemoryVault();
        var p = new VpnProfile { Name = "Site", Server = "192.0.2.1", Identity = "alice" };
        ProfileStore.Save(vault, p, new byte[] { 1 }, new byte[] { 2, 0 });
        vault.Operations.Clear();
        return (vault, p);
    }

    private static VpnProfile Copy(VpnProfile p) => new() { Id = p.Id, Name = p.Name, Server = p.Server, Identity = p.Identity };

    [Fact]
    public void Nouveau_serveur_sans_secrets_ils_sont_effaces_avant_le_profil()
    {
        var (vault, p) = Stored();
        var moved = Copy(p);
        moved.Server = "198.51.100.7";

        Assert.True(ProfileStore.Save(vault, moved, null, null));   // secrets effacés : à ressaisir

        Assert.Equal(new[] { "delete psk", "delete eap", "write profil" }, vault.Operations);
        Assert.False(vault.Exists("FortiVpnClient:psk:" + p.Id));
        Assert.False(vault.Exists("FortiVpnClient:eap:" + p.Id));
        Assert.Equal(1, vault.ForgottenPins);
    }

    [Fact]
    public void Nouvel_identifiant_avec_nouveaux_secrets_anciens_effaces_d_abord()
    {
        var (vault, p) = Stored();
        var moved = Copy(p);
        moved.Identity = "bob";

        Assert.False(ProfileStore.Save(vault, moved, new byte[] { 9 }, new byte[] { 8, 0 }));

        Assert.Equal(new[] { "delete psk", "delete eap", "write profil", "write psk", "write eap" }, vault.Operations);
        Assert.Equal(new byte[] { 9 }, vault.Read("FortiVpnClient:psk:" + p.Id));
    }

    [Fact]
    public void Arret_au_milieu_les_anciens_secrets_ne_suivent_jamais_la_nouvelle_cible()
    {
        var (vault, p) = Stored();
        var moved = Copy(p);
        moved.Server = "198.51.100.7";
        vault.FailOnWritePrefix = "FortiVpnClient:profil:";

        Assert.Throws<IOException>(() => ProfileStore.Save(vault, moved, null, null));

        // Profil inchangé (ancien serveur) et secrets effacés : rien de l'ancienne cible ne part vers la nouvelle
        Assert.False(vault.Exists("FortiVpnClient:psk:" + p.Id));
        Assert.False(vault.Exists("FortiVpnClient:eap:" + p.Id));
        Assert.Equal("192.0.2.1", ProfileStore.LoadAll(vault).Single().Server);
    }

    [Fact]
    public void Meme_cible_secrets_gardes()
    {
        var (vault, p) = Stored();
        var renamed = Copy(p);
        renamed.Name = "Site renommé";

        Assert.False(ProfileStore.Save(vault, renamed, null, null));

        Assert.Equal(new[] { "write profil" }, vault.Operations);
        Assert.True(vault.Exists("FortiVpnClient:psk:" + p.Id));
        Assert.Equal(0, vault.ForgottenPins);
    }
}
