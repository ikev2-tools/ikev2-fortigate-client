using System.Text.Json;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Profiles;

public class VpnProfileTests
{
    private static VpnProfile Valid() => new()
    {
        Name = "Site test",
        Server = "vpn.example.com",
        Identity = "utilisateur",
        Subnets = { "10.0.0.0/24" }
    };

    [Fact]
    public void Profil_valide() => Assert.Empty(Valid().Validate());

    [Fact]
    public void Champs_obligatoires()
    {
        var errors = new VpnProfile().Validate();
        Assert.Contains(errors, e => e.Contains("nom"));
        Assert.Contains(errors, e => e.Contains("serveur"));
        Assert.Contains(errors, e => e.Contains("identifiant"));
        Assert.DoesNotContain(errors, e => e.Contains("sous-réseau"));   // facultatif : automatique
    }

    [Theory]
    [InlineData("Site\u001b[31m rouge")]   // séquence ANSI
    [InlineData("Site\nFaux journal")]    // fausse ligne de journal
    [InlineData("Site\u0000")]
    [InlineData("Site\u009b")]            // CSI C1
    [InlineData("Site \u202Etxt.exe")]    // inversion du sens d'écriture
    public void Nom_avec_caractere_de_controle_refuse(string name)
    {
        var p = Valid();
        p.Name = name;
        Assert.Contains(p.Validate(), e => e.Contains("contrôle") || e.Contains("control"));
    }

    [Fact]
    public void Nom_accentue_et_emoji_acceptes()
    {
        var p = Valid();
        p.Name = "Siège — Lyon 🚀";
        Assert.Empty(p.Validate());
    }

    [Fact]
    public void Nom_identifiant_et_sous_reseaux_limites()
    {
        var p = Valid();
        p.Name = new string('n', VpnProfile.MaxNameLength + 1);
        p.Identity = new string('i', VpnProfile.MaxIdentityLength + 1);
        p.Subnets = Enumerable.Range(0, VpnProfile.MaxSubnets + 1).Select(i => $"10.{i / 256}.{i % 256}.0/24").ToList();
        var errors = p.Validate();
        Assert.Contains(errors, e => e.Contains("nom") && e.Contains("64"));
        Assert.Contains(errors, e => e.Contains("identifiant") && e.Contains("128"));
        Assert.Contains(errors, e => e.Contains("128 sous-réseaux"));

        p = Valid();
        p.Identity = new string('i', VpnProfile.MaxIdentityLength);
        Assert.Empty(p.Validate());
    }

    [Theory]
    [InlineData("pas un serveur!")]
    [InlineData("1.2.3.4'; calc")]
    public void Serveur_invalide(string server)
    {
        var p = Valid();
        p.Server = server;
        Assert.Contains(p.Validate(), e => e.Contains("Serveur invalide"));
    }

    [Fact]
    public void Sous_reseaux_qui_se_chevauchent()
    {
        var p = Valid();
        p.Subnets.Add("10.0.0.128/25");
        Assert.Contains(p.Validate(), e => e.Contains("chevauchent"));
    }

    [Fact]
    public void Le_JSON_du_coffre_ne_contient_que_les_champs_du_profil()
    {
        string json = JsonSerializer.Serialize(Valid());
        using var doc = JsonDocument.Parse(json);
        var names = doc.RootElement.EnumerateObject().Select(p => p.Name).OrderBy(n => n).ToArray();
        Assert.Equal(new[] { "DhGroup", "EspEncryption", "EspIntegrity", "Id", "Identity", "IkeEncryption", "IkeHash", "Name", "Server", "Subnets", "TcpPort", "Transport" }, names);
    }
}

public class VpnProfileAutoSubnetTests
{
    [Fact]
    public void Profil_sans_sous_reseau_est_valide()
    {
        var p = new VpnProfile { Name = "Auto", Server = "vpn.example.com", Identity = "u" };
        Assert.Empty(p.Validate());
        Assert.Empty(p.GetSubnets());
    }
}
