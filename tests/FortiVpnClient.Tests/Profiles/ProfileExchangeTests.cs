using System.Text;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Profiles;

// Export / import au format maison « .fvpn » (chiffré par mot de passe). Aucune donnée réelle :
// serveur de documentation (RFC 5737), secrets factices.
public class ProfileExchangeTests
{
    private static ExchangeItem Sample(string name = "Site A", string server = "192.0.2.1") => new()
    {
        Profile = new VpnProfile
        {
            Name = name,
            Server = server,
            Identity = "alice",
            Transport = VpnTransport.Tcp,
            TcpPort = 10443,
            Subnets = { "10.0.0.0/24", "10.1.0.0/16" }
        },
        Psk = Encoding.UTF8.GetBytes("shared-secret"),
        PasswordUtf16 = Encoding.Unicode.GetBytes("p@ssw0rd")
    };

    [Fact]
    public void RoundTrip_Preserves_Profile_And_Secrets()
    {
        byte[] file = ProfileExchange.Export(new[] { Sample() }, "voyage1234");
        var items = ProfileExchange.Import(file, "voyage1234");

        var it = Assert.Single(items);
        Assert.Equal("Site A", it.Profile.Name);
        Assert.Equal("192.0.2.1", it.Profile.Server);
        Assert.Equal("alice", it.Profile.Identity);
        Assert.Equal(VpnTransport.Tcp, it.Profile.Transport);
        Assert.Equal(10443, it.Profile.TcpPort);
        Assert.Equal(new[] { "10.0.0.0/24", "10.1.0.0/16" }, it.Profile.Subnets);
        Assert.Equal("shared-secret", Encoding.UTF8.GetString(it.Psk));
        Assert.Equal("p@ssw0rd", Encoding.Unicode.GetString(it.PasswordUtf16));
    }

    [Fact]
    public void Import_Assigns_New_Id()
    {
        var src = Sample();
        byte[] file = ProfileExchange.Export(new[] { src }, "pw-correct-horse");
        var it = Assert.Single(ProfileExchange.Import(file, "pw-correct-horse"));
        Assert.NotEqual(src.Profile.Id, it.Profile.Id);
    }

    [Fact]
    public void Wrong_Password_Is_Rejected()
    {
        byte[] file = ProfileExchange.Export(new[] { Sample() }, "le-bon-mot-de-passe");
        Assert.Throws<InvalidOperationException>(() => ProfileExchange.Import(file, "le-mauvais"));
    }

    [Fact]
    public void Tampered_File_Is_Rejected()
    {
        byte[] file = ProfileExchange.Export(new[] { Sample() }, "secret99");
        file[^1] ^= 0xFF;   // un octet modifié (données ou tag d'authentification)
        Assert.Throws<InvalidOperationException>(() => ProfileExchange.Import(file, "secret99"));
    }

    [Fact]
    public void Tampered_Header_Is_Rejected()
    {
        byte[] file = ProfileExchange.Export(new[] { Sample() }, "secret99");
        file[7] ^= 0xFF;   // un octet du sel (dans l'en-tête, utilisé comme données associées)
        Assert.Throws<InvalidOperationException>(() => ProfileExchange.Import(file, "secret99"));
    }

    [Fact]
    public void Not_An_Fvpn_File_Is_Rejected()
    {
        Assert.Throws<FormatException>(() => ProfileExchange.Import(Encoding.UTF8.GetBytes("pas un fichier fvpn du tout"), "x"));
    }

    [Fact]
    public void Multiple_Connections_RoundTrip()
    {
        byte[] file = ProfileExchange.Export(new[] { Sample("A", "192.0.2.1"), Sample("B", "198.51.100.2") }, "lot-complet");
        var items = ProfileExchange.Import(file, "lot-complet");
        Assert.Equal(2, items.Count);
        Assert.Equal(new[] { "A", "B" }, items.Select(i => i.Profile.Name).ToArray());
    }

    [Fact]
    public void Export_Without_Password_Is_Rejected()
    {
        Assert.Throws<ArgumentException>(() => ProfileExchange.Export(new[] { Sample() }, ""));
    }
}
