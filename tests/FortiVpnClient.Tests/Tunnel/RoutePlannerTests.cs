using System.Net;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Tunnel;

namespace FortiVpnClient.Tests.Tunnel;

public class RoutePlannerTests
{
    private static readonly IPAddress Server = IPAddress.Parse("203.0.113.10");   // TEST-NET-3
    private static readonly Ipv4Subnet[] All = { Ipv4Subnet.Everything };
    private static Ipv4Subnet[] S(params string[] cidr) => cidr.Select(Ipv4Subnet.Parse).ToArray();

    [Fact]
    public void TSr_precis_utilise_tel_quel()
    {
        var plan = RoutePlanner.Plan(S("10.0.0.0/24"), null, Server, out var error);
        Assert.Null(error);
        Assert.Equal("10.0.0.0/24", Assert.Single(plan!.Routes).ToString());
        Assert.Contains("accordés", plan.Source);
    }

    [Fact]
    public void TSr_tout_internet_avec_liste_split_utilise_la_liste()
    {
        var plan = RoutePlanner.Plan(All, S("10.0.0.0/24", "10.0.5.0/24"), Server, out var error);
        Assert.Null(error);
        Assert.Equal(new[] { "10.0.0.0/24", "10.0.5.0/24" }, plan!.Routes.Select(r => r.ToString()));
        Assert.Contains("split tunnel", plan.Source);
    }

    [Fact]
    public void TSr_tout_internet_sans_liste_split_tunnel_complet()
    {
        var plan = RoutePlanner.Plan(All, Array.Empty<Ipv4Subnet>(), Server, out var error,
            localNetworks: S("192.168.1.0/24"));
        Assert.Null(error);
        Assert.True(plan!.FullTunnel);
        Assert.Equal(new[] { "0.0.0.0/1", "128.0.0.0/1" }, plan.Routes.Select(r => r.ToString()));
        Assert.Empty(plan.Warnings);   // réseau local : route plus précise, pas de chevauchement signalé
        Assert.Contains("tunnel complet", plan.Source);
    }

    [Fact]
    public void Liste_split_trop_large_tunnel_complet()
    {
        var plan = RoutePlanner.Plan(All, new[] { Ipv4Subnet.Everything }, Server, out var error);
        Assert.Null(error);
        Assert.True(plan!.FullTunnel);
    }

    [Fact]
    public void TSr_tout_internet_utilise_les_reseaux_du_profil()
    {
        var plan = RoutePlanner.Plan(All, null, Server, out var error, requested: S("10.0.0.0/24", "10.1.0.0/16"));
        Assert.Null(error);
        Assert.False(plan!.FullTunnel);
        Assert.Equal(new[] { "10.0.0.0/24", "10.1.0.0/16" }, plan.Routes.Select(r => r.ToString()));
        Assert.Contains("profil", plan.Source);
    }

    [Fact]
    public void TSr_tout_internet_liste_split_prioritaire_sur_le_profil()
    {
        var plan = RoutePlanner.Plan(All, S("10.0.0.0/24"), Server, out var error, requested: S("10.0.0.0/16"));
        Assert.Null(error);
        Assert.Equal("10.0.0.0/24", Assert.Single(plan!.Routes).ToString());
        Assert.Contains("split tunnel", plan.Source);
    }

    [Fact]
    public void Profil_restreint_toujours_la_liste_split()
    {
        Assert.Null(RoutePlanner.Plan(All, S("10.0.0.0/16"), Server, out var error, requested: S("10.0.0.0/24")));
        Assert.Contains("plus que", error);
    }

    [Fact]
    public void Reseau_du_profil_contenant_le_FortiGate_refuse()
    {
        Assert.Null(RoutePlanner.Plan(All, null, Server, out var error, requested: S("203.0.113.0/24")));
        Assert.Contains("FortiGate", error);
    }

    [Fact]
    public void Reseau_tres_large_partiel_sans_liste_ni_profil_refuse()
    {
        // Le FortiGate accorde 10.0.0.0/7 (trop large) mais pas tout : ni tunnel complet, ni routes devinées
        Assert.Null(RoutePlanner.Plan(S("10.0.0.0/7"), null, Server, out var error));
        Assert.Contains("10.0.0.0/7", error);
    }

    [Fact]
    public void Tunnel_complet_refuse_si_une_autre_connexion_est_active()
    {
        var other = new TunnelClaim(Guid.NewGuid(), "GPS", IPAddress.Parse("198.51.100.20"), S("10.1.0.0/16"));
        Assert.Null(RoutePlanner.Plan(All, null, Server, out var error, otherTunnels: new[] { other }));
        Assert.Contains("« GPS »", error);
        Assert.Contains("Réseaux distants", error);
        Assert.True(RoutePlanner.BlockedByOtherConnection(error!, new[] { other }));
    }

    [Fact]
    public void Connexion_refusee_pendant_un_tunnel_complet()
    {
        var full = new TunnelClaim(Guid.NewGuid(), "Siège", IPAddress.Parse("198.51.100.20"), RoutePlanner.FullTunnelRoutes);
        Assert.Null(RoutePlanner.Plan(S("10.2.0.0/16"), null, Server, out var error, otherTunnels: new[] { full }));
        Assert.Contains("« Siège »", error);
        Assert.Contains("tout le trafic", error);
    }

    [Fact]
    public void Couverture_de_tout_IPv4()
    {
        Assert.True(RoutePlanner.CoversEverything(All));
        Assert.True(RoutePlanner.CoversEverything(RoutePlanner.FullTunnelRoutes));
        Assert.False(RoutePlanner.CoversEverything(S("0.0.0.0/1")));
        Assert.False(RoutePlanner.CoversEverything(S("0.0.0.0/1", "192.0.0.0/2")));
        Assert.False(RoutePlanner.IsFullTunnel(Array.Empty<Ipv4Subnet>()));
    }

    [Fact]
    public void Reseau_qui_contient_le_FortiGate_refuse()
    {
        Assert.Null(RoutePlanner.Plan(S("203.0.113.0/24"), null, Server, out var error));
        Assert.Contains("FortiGate", error);
    }

    [Fact]
    public void Aucun_reseau_accorde_refuse()
    {
        Assert.Null(RoutePlanner.Plan(Array.Empty<Ipv4Subnet>(), null, Server, out var error));
        Assert.NotNull(error);
    }
}

public class ConfigModeSplitTests
{
    [Fact]
    public void Lecture_INTERNAL_IP4_SUBNET()
    {
        byte[] cp =
        {
            2, 0, 0, 0,                                  // CFG_REPLY
            0, 1, 0, 4, 10, 9, 9, 9,                     // INTERNAL_IP4_ADDRESS (ignoré ici)
            0, 13, 0, 8, 10, 0, 0, 0, 255, 255, 255, 0,  // 10.0.0.0/24
            0, 13, 0, 8, 172, 16, 0, 0, 255, 240, 0, 0,  // 172.16.0.0/12
            0, 13, 0, 8, 10, 1, 0, 0, 255, 0, 255, 0     // masque non contigu : ignoré
        };
        var subnets = IkeLogin.ParseSplitSubnets(cp).Select(s => s.ToString()).ToArray();
        Assert.Equal(new[] { "10.0.0.0/24", "172.16.0.0/12" }, subnets);
    }
}

public class RoutePlannerHardeningTests
{
    private static readonly System.Net.IPAddress Server = System.Net.IPAddress.Parse("203.0.113.10");
    private static Ipv4Subnet[] S(params string[] cidr) => cidr.Select(Ipv4Subnet.Parse).ToArray();

    [Fact]
    public void Plus_que_demande_refuse()
    {
        Assert.Null(RoutePlanner.Plan(S("10.0.0.0/16"), null, Server, out var error, requested: S("10.0.0.0/24")));
        Assert.Contains("plus que", error);
    }

    [Fact]
    public void Moins_que_demande_accepte() =>
        Assert.NotNull(RoutePlanner.Plan(S("10.0.0.0/25"), null, Server, out _, requested: S("10.0.0.0/24")));

    [Theory]
    [InlineData("127.0.0.0/8")]
    [InlineData("169.254.0.0/16")]
    [InlineData("224.0.0.0/8")]
    public void Plages_reservees_refusees(string cidr) =>
        Assert.Null(RoutePlanner.Plan(S(cidr), null, Server, out _));

    [Fact]
    public void Espace_total_plafonne()
    {
        Assert.Null(RoutePlanner.Plan(S("10.0.0.0/8", "11.0.0.0/8"), null, Server, out var error));
        Assert.Contains("maximum", error);
    }

    [Fact]
    public void Chevauchement_avec_le_reseau_local_signale_sans_refuser()
    {
        var plan = RoutePlanner.Plan(S("192.168.1.0/24"), null, Server, out var error, localNetworks: S("192.168.1.0/24"));
        Assert.Null(error);
        Assert.Single(plan!.Warnings);
    }
}

// Route de l'adresse du FortiGate en tunnel complet : lecture de « ip -4 route get » (Linux) et de la sortie
// du script PowerShell (Windows)
public class ServerRouteParsingTests
{
    [Fact]
    public void Linux_route_par_passerelle()
    {
        var r = NetworkConfigurator.ParseLinuxRouteGet(
            "203.0.113.10 via 192.168.1.1 dev wlp2s0 src 192.168.1.20 uid 0 \n    cache \n");
        Assert.NotNull(r);
        Assert.Equal(IPAddress.Parse("192.168.1.1"), r!.Value.Gateway);
        Assert.Equal("wlp2s0", r.Value.Device);
    }

    [Fact]
    public void Linux_route_directe_sans_passerelle()
    {
        var r = NetworkConfigurator.ParseLinuxRouteGet("192.168.1.5 dev eth0 src 192.168.1.20 uid 1000\n    cache\n");
        Assert.NotNull(r);
        Assert.Null(r!.Value.Gateway);
        Assert.Equal("eth0", r.Value.Device);
    }

    [Fact]
    public void Linux_route_avec_table_et_marque()
    {
        var r = NetworkConfigurator.ParseLinuxRouteGet("203.0.113.10 via 10.0.0.1 dev enp3s0.100 table 100 src 10.0.0.5 mark 0x1 uid 0");
        Assert.Equal("enp3s0.100", r!.Value.Device);
        Assert.Equal(IPAddress.Parse("10.0.0.1"), r.Value.Gateway);
    }

    [Theory]
    [InlineData("")]
    [InlineData("local 127.0.0.1 dev lo src 127.0.0.1 uid 0")]
    [InlineData("unreachable 203.0.113.10 uid 0")]
    [InlineData("203.0.113.10 via fe80::1 dev eth0")]
    [InlineData("203.0.113.10 via 192.168.1.1 dev -evil")]
    [InlineData("203.0.113.10 via 192.168.1.1 dev eth0;rm")]
    [InlineData("203.0.113.10 via 192.168.1.1 dev averyveryverylongname")]
    [InlineData("203.0.113.10 via 192.168.1.1")]
    public void Linux_sortie_inattendue_refusee(string output) =>
        Assert.Null(NetworkConfigurator.ParseLinuxRouteGet(output));

    [Fact]
    public void Windows_route_par_passerelle()
    {
        var server = IPAddress.Parse("203.0.113.10");
        Assert.True(NetworkConfigurator.ParseWindowsServerRoute(server, "ROUTE 12 192.168.1.1\r\n", out var route));
        Assert.Equal(12, route!.InterfaceIndex);
        Assert.Equal(IPAddress.Parse("192.168.1.1"), route.Gateway);
        Assert.Equal(server, route.Server);
    }

    [Fact]
    public void Windows_FortiGate_sur_le_reseau_local()
    {
        Assert.True(NetworkConfigurator.ParseWindowsServerRoute(IPAddress.Loopback, "ONLINK\r\n", out var route));
        Assert.Null(route);
    }

    [Theory]
    [InlineData("")]
    [InlineData("ROUTE x 192.168.1.1")]
    [InlineData("ROUTE 12 fe80::1")]
    [InlineData("ROUTE -1 192.168.1.1")]
    public void Windows_sortie_inattendue_refusee(string output) =>
        Assert.False(NetworkConfigurator.ParseWindowsServerRoute(IPAddress.Loopback, output, out _));
}
