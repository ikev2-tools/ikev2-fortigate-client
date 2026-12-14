using System.Net;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Tunnel;

namespace FortiVpnClient.Tests.Tunnel;

// Plusieurs VPN en même temps : un réseau n'appartient qu'à une connexion, et aucune route ne capture
// l'adresse d'un autre FortiGate. Adresses de documentation (RFC 5737) et privées.
public class MultiTunnelTests
{
    private static readonly IPAddress ServerA = IPAddress.Parse("203.0.113.10");
    private static readonly IPAddress ServerB = IPAddress.Parse("198.51.100.20");

    private static List<Ipv4Subnet> Nets(params string[] s) => s.Select(Ipv4Subnet.Parse).ToList();

    private static TunnelClaim Other(string name, IPAddress server, params string[] nets) =>
        new(Guid.NewGuid(), name, server, Nets(nets));

    [Fact]
    public void Separate_Networks_Both_Kept()
    {
        var plan = RoutePlanner.Plan(Nets("10.2.0.0/16"), null, ServerB, out var error,
            otherTunnels: new[] { Other("GPS", ServerA, "10.1.0.0/16") });
        Assert.Null(error);
        Assert.Equal(Nets("10.2.0.0/16"), plan!.Routes);
        Assert.Empty(plan.VpnConflicts);
    }

    [Fact]
    public void Overlapping_Network_Stays_With_First_Connection()
    {
        var plan = RoutePlanner.Plan(Nets("192.168.1.0/24", "10.2.0.0/16"), null, ServerB, out var error,
            otherTunnels: new[] { Other("GPS", ServerA, "192.168.1.0/24") });
        Assert.Null(error);
        Assert.Equal(Nets("10.2.0.0/16"), plan!.Routes);
        Assert.Single(plan.VpnConflicts);
        Assert.Contains("GPS", plan.VpnConflicts[0]);
    }

    [Fact]
    public void All_Networks_Taken_Refused()
    {
        var plan = RoutePlanner.Plan(Nets("192.168.1.0/24"), null, ServerB, out var error,
            otherTunnels: new[] { Other("GPS", ServerA, "192.168.0.0/16") });
        Assert.Null(plan);
        Assert.Contains("GPS", error);
    }

    [Fact]
    public void Route_Capturing_Other_FortiGate_Is_Dropped()
    {
        // Le réseau 198.51.100.0/24 contient le FortiGate de « GPS » : le prendre couperait GPS
        var plan = RoutePlanner.Plan(Nets("198.51.100.0/24", "10.2.0.0/16"), null, IPAddress.Parse("192.0.2.1"), out var error,
            otherTunnels: new[] { Other("GPS", ServerB, "10.1.0.0/16") });
        Assert.Null(error);
        Assert.Equal(Nets("10.2.0.0/16"), plan!.Routes);
    }

    [Fact]
    public void Server_Inside_Other_Tunnel_Refused()
    {
        var plan = RoutePlanner.Plan(Nets("10.2.0.0/16"), null, IPAddress.Parse("10.1.5.5"), out var error,
            otherTunnels: new[] { Other("GPS", ServerA, "10.1.0.0/16") });
        Assert.Null(plan);
        Assert.Contains("GPS", error);
    }

    [Fact]
    public void Registry_Excludes_Self_And_Unregisters()
    {
        var me = Guid.NewGuid();
        var other = Other("GEIQ", ServerB, "10.9.0.0/16");
        TunnelRegistry.Register(new TunnelClaim(me, "moi", ServerA, Nets("10.8.0.0/16")));
        TunnelRegistry.Register(other);
        try
        {
            var seen = TunnelRegistry.Others(me);
            Assert.Contains(seen, c => c.ProfileId == other.ProfileId);
            Assert.DoesNotContain(seen, c => c.ProfileId == me);
        }
        finally
        {
            TunnelRegistry.Unregister(me);
            TunnelRegistry.Unregister(other.ProfileId);
        }
        Assert.DoesNotContain(TunnelRegistry.Others(Guid.Empty), c => c.ProfileId == me || c.ProfileId == other.ProfileId);
    }
}
