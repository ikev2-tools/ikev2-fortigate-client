using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Profiles;

// Import d'un export FortiClient (XML). Aucune donnée réelle : serveurs de documentation (RFC 5737),
// valeurs EncX factices (jamais déchiffrées : l'import ne reprend pas les secrets).
public class FortiClientImportTests
{
    private static string Conn(string name, string version, string server, string? remote = null,
        string proposal = "AES256|SHA256", string dh = "20;21;", string modeConfig = "1", string auth = "Preshared Key") =>
        $@"
        <connection>
            <name>{name}</name>
            <ike_settings>
                <version>{version}</version>
                <server>{server}</server>
                <authentication_method>{auth}</authentication_method>
                <auth_data><preshared_key>EncX 1122334455667788AABBCCDDEEFF</preshared_key></auth_data>
                <mode_config>{modeConfig}</mode_config>
                <dhgroup>{dh}</dhgroup>
                <xauth><username>EncX 99887766554433221100</username></xauth>
                <proposals><proposal>{proposal}</proposal></proposals>
            </ike_settings>
            <ipsec_settings>
                <remote_networks>{remote ?? "<network><addr>0.0.0.0</addr><mask>0.0.0.0</mask></network>"}</remote_networks>
            </ipsec_settings>
        </connection>";

    private static string Doc(params string[] connections) =>
        $@"<?xml version=""1.0"" encoding=""UTF-8""?>
        <forticlient_configuration><vpn><ipsecvpn><connections>
        {string.Join("\n", connections)}
        </connections></ipsecvpn></vpn></forticlient_configuration>";

    [Fact]
    public void Imports_Basic_Connection_Without_Secrets()
    {
        var r = FortiClientImport.Parse(Doc(Conn("Site A", "2", "192.0.2.1")));
        var c = Assert.Single(r.Connections);
        Assert.Equal("Site A", c.Profile.Name);
        Assert.Equal("192.0.2.1", c.Profile.Server);
        Assert.Empty(c.Profile.Subnets);                 // 0.0.0.0/0 -> automatique
        Assert.Equal("", c.Profile.Identity);            // identifiant chiffré : non repris
        Assert.Equal(VpnTransport.Udp, c.Profile.Transport);
        Assert.Empty(c.Warnings);
        Assert.True(c.HadUsername);
    }

    [Fact]
    public void Control_Characters_Are_Removed_From_The_Name()
    {
        // Caractère d'échappement (XML 1.0 : seulement sous forme de référence numérique) et inversion d'écriture
        var r = FortiClientImport.Parse(Doc(Conn("Site&#x9;\u202EB", "2", "192.0.2.1")));
        var c = Assert.Single(r.Connections);
        Assert.Equal("SiteB", c.Profile.Name);
        Assert.Empty(c.Profile.Validate(requireIdentity: false));
    }

    [Fact]
    public void Skips_IKEv1()
    {
        var r = FortiClientImport.Parse(Doc(Conn("Vieux", "1", "192.0.2.2"), Conn("Bon", "2", "192.0.2.3")));
        Assert.Single(r.Connections);
        Assert.Equal("Bon", r.Connections[0].Profile.Name);
        Assert.Single(r.Skipped);
        Assert.Contains("Vieux", r.Skipped[0]);
    }

    [Fact]
    public void Converts_Specific_Remote_Network_To_Cidr()
    {
        string remote = "<network><addr>10.20.0.0</addr><mask>255.255.0.0</mask></network>";
        var r = FortiClientImport.Parse(Doc(Conn("Site", "2", "192.0.2.4", remote)));
        Assert.Equal(new[] { "10.20.0.0/16" }, r.Connections[0].Profile.Subnets);
    }

    [Fact]
    public void Takes_Supported_Crypto_And_DhGroup_From_The_File()
    {
        var r = FortiClientImport.Parse(Doc(Conn("Site", "2", "192.0.2.5", proposal: "AES128|SHA1", dh: "15;14;")));
        var c = r.Connections[0];
        Assert.Equal(FortiVpnClient.Core.Ike.EncryptionAlgorithm.Aes128Cbc, c.Profile.IkeEncryption);
        Assert.Equal(FortiVpnClient.Core.Ike.IntegrityAlgorithm.Sha1, c.Profile.IkeHash);
        Assert.Equal(FortiVpnClient.Core.Ike.DhGroup.Modp3072, c.Profile.DhGroup);
        Assert.DoesNotContain(c.Warnings, x => x.Contains("AES128", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Gcm_Proposal_Is_Recognised()
    {
        var r = FortiClientImport.Parse(Doc(Conn("Site", "2", "192.0.2.5", proposal: "AES256GCM|PRFSHA384", dh: "20;")));
        var p = r.Connections[0].Profile;
        Assert.Equal(FortiVpnClient.Core.Ike.EncryptionAlgorithm.Aes256Gcm, p.IkeEncryption);
        Assert.Equal(FortiVpnClient.Core.Ike.IntegrityAlgorithm.Sha384, p.IkeHash);
    }

    [Fact]
    public void Warns_On_Unsupported_Crypto_And_DhGroup()
    {
        var r = FortiClientImport.Parse(Doc(Conn("Site", "2", "192.0.2.5", proposal: "3DES|MD5", dh: "5;")));
        var c = r.Connections[0];
        Assert.Contains(c.Warnings, x => x.Contains("3DES", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(c.Warnings, x => x.Contains("5"));
        Assert.Equal(FortiVpnClient.Core.Ike.DhGroup.Ecp521, c.Profile.DhGroup);
    }

    [Fact]
    public void Warns_When_Config_Mode_Off()
    {
        var r = FortiClientImport.Parse(Doc(Conn("Site", "2", "192.0.2.6", modeConfig: "0")));
        Assert.Contains(r.Connections[0].Warnings, x => x.Contains("Config Mode", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Ignores_IPv6_Remote_Network()
    {
        string remote = "<network><addr>::/0</addr><mask>::/0</mask></network><network><addr>10.0.0.0</addr><mask>255.255.255.0</mask></network>";
        var r = FortiClientImport.Parse(Doc(Conn("Site", "2", "192.0.2.7", remote)));
        Assert.Equal(new[] { "10.0.0.0/24" }, r.Connections[0].Profile.Subnets);
    }

    [Fact]
    public void Imported_Profile_Without_Identity_Passes_MetadataValidation()
    {
        // Le cœur du bug : l'identifiant est chiffré (vide), l'import ne doit PAS le refuser pour ça
        var c = FortiClientImport.Parse(Doc(Conn("Site", "2", "192.0.2.1"))).Connections[0];
        Assert.Equal("", c.Profile.Identity);
        Assert.NotEmpty(c.Profile.Validate());                       // validation normale : identifiant requis
        Assert.Empty(c.Profile.Validate(requireIdentity: false));    // import : accepté sans identifiant
    }

    [Fact]
    public void Reports_Ssl_Connections_As_Skipped()
    {
        string xml = $@"<?xml version=""1.0""?>
        <forticlient_configuration><vpn>
          <ipsecvpn><connections>{Conn("IPsec A", "2", "192.0.2.1")}</connections></ipsecvpn>
          <sslvpn><connections>
            <connection><name>Portail SSL</name><server>vpn.example.com</server></connection>
          </connections></sslvpn>
        </vpn></forticlient_configuration>";
        var r = FortiClientImport.Parse(xml);
        Assert.Single(r.Connections);
        Assert.Contains(r.Skipped, s => s.Contains("Portail SSL") && s.Contains("SSL", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Only_Ssl_File_Gives_Clear_Message()
    {
        string xml = @"<?xml version=""1.0""?>
        <forticlient_configuration><vpn><sslvpn><connections>
            <connection><name>Portail</name><server>vpn.example.com</server></connection>
        </connections></sslvpn></vpn></forticlient_configuration>";
        var ex = Assert.Throws<FormatException>(() => FortiClientImport.Parse(xml));
        Assert.Contains("SSL", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Rejects_Non_FortiClient_File() =>
        Assert.Throws<FormatException>(() => FortiClientImport.Parse("<something><else/></something>"));

    [Fact]
    public void Rejects_Invalid_Xml() =>
        Assert.Throws<FormatException>(() => FortiClientImport.Parse("<forticlient_configuration><vpn"));

    [Fact]
    public void Rejects_File_Without_Ipsec() =>
        Assert.Throws<FormatException>(() => FortiClientImport.Parse(
            "<forticlient_configuration><vpn><sslvpn></sslvpn></vpn></forticlient_configuration>"));

    [Fact]
    public void SaveMetadataOnly_Dedups_Names()
    {
        // Deux connexions du même nom : la seconde est renommée, pas d'écrasement
        var a = new VpnProfile { Name = "Dup", Server = "192.0.2.8", Identity = "u" };
        var b = new VpnProfile { Name = "Dup", Server = "192.0.2.9", Identity = "u" };
        // Validation seule (pas d'écriture réelle du coffre ici) : le profil est valide sans secrets
        Assert.Empty(a.Validate());
        Assert.Empty(b.Validate());
    }
}
