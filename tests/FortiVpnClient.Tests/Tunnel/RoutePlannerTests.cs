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
    public void TSr_tout_internet_sans_liste_split_refuse()
    {
        Assert.Null(RoutePlanner.Plan(All, Array.Empty<Ipv4Subnet>(), Server, out var error));
        Assert.Contains("0.0.0.0/0", error);
    }

    [Fact]
    public void Liste_split_trop_large_refusee()
    {
        Assert.Null(RoutePlanner.Plan(All, new[] { Ipv4Subnet.Everything }, Server, out var error));
        Assert.NotNull(error);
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
