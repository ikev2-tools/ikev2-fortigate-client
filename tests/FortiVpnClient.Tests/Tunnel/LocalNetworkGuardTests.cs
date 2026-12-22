using System.Net;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Session;
using FortiVpnClient.Core.Tunnel;

namespace FortiVpnClient.Tests.Tunnel;

// IP interne dans un réseau local, routes qui couvrent la passerelle ou le DNS du PC, DNS du tunnel complet
public class LocalNetworkGuardTests
{
    private static readonly IPAddress Server = IPAddress.Parse("203.0.113.10");
    private static readonly Ipv4Subnet[] Home = { Ipv4Subnet.Parse("192.168.1.0/24") };

    [Fact]
    public void Assigned_Ip_Inside_A_Local_Network_Is_Refused()
    {
        string? error = RoutePlanner.CheckAssignedIp(IPAddress.Parse("192.168.1.77"), Server, localNetworks: Home);
        Assert.NotNull(error);
        Assert.Contains("192.168.1.0/24", error);
        Assert.Null(RoutePlanner.CheckAssignedIp(IPAddress.Parse("10.99.134.200"), Server, localNetworks: Home));
    }

    [Fact]
    public void Route_Containing_The_Gateway_Or_Local_Dns_Is_Named_In_A_Warning()
    {
        var services = new LocalServices(new[] { IPAddress.Parse("192.168.1.1") }, new[] { IPAddress.Parse("10.0.0.53") });
        var plan = RoutePlanner.Plan(new[] { Ipv4Subnet.Parse("192.168.1.0/24"), Ipv4Subnet.Parse("10.0.0.0/24") }, null, Server,
            out var error, localNetworks: Home, localServices: services);
        Assert.Null(error);
        Assert.Equal(2, plan!.InfrastructureWarnings!.Count);
        Assert.Contains(plan.InfrastructureWarnings, w => w.Contains("192.168.1.1"));
        Assert.Contains(plan.InfrastructureWarnings, w => w.Contains("10.0.0.53"));
    }

    [Fact]
    public void Route_Away_From_Gateway_And_Dns_Has_No_Infrastructure_Warning()
    {
        var services = new LocalServices(new[] { IPAddress.Parse("192.168.1.1") }, new[] { IPAddress.Parse("192.168.1.1") });
        var plan = RoutePlanner.Plan(new[] { Ipv4Subnet.Parse("10.0.0.0/16") }, null, Server, out _, localServices: services);
        Assert.Empty(plan!.InfrastructureWarnings!);
    }

    [Fact]
    public void Local_Services_Are_IPv4() =>
        Assert.All(RoutePlanner.LocalServicesNow().Gateways.Concat(RoutePlanner.LocalServicesNow().DnsServers),
            a => Assert.Equal(System.Net.Sockets.AddressFamily.InterNetwork, a.AddressFamily));

    [Fact]
    public void Full_Tunnel_Warning_Says_IPv4_Only()
    {
        // Les deux langues nomment IPv4 et IPv6 (pas de bascule de langue : état global partagé entre tests)
        Assert.Contains("IPv4", RoutePlanner.FullTunnelWarning);
        Assert.Contains("IPv6", RoutePlanner.FullTunnelWarning);
    }

    [Fact]
    public void Linux_Full_Tunnel_Routes_All_Dns_Names_Through_The_Vpn()
    {
        Assert.Equal(new[] { "domain", "fortivpn0", "corp.example", "~." }, DnsConfigurator.LinuxDomainArgs("fortivpn0", "corp.example", fullTunnel: true));
        Assert.Equal(new[] { "domain", "fortivpn0", "~." }, DnsConfigurator.LinuxDomainArgs("fortivpn0", null, fullTunnel: true));
        Assert.Equal(new[] { "domain", "fortivpn0", "corp.example" }, DnsConfigurator.LinuxDomainArgs("fortivpn0", "corp.example", fullTunnel: false));
        Assert.Null(DnsConfigurator.LinuxDomainArgs("fortivpn0", null, fullTunnel: false));
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(1, false)]   // ancien message authentique rejoué
    [InlineData(2, false)]
    public void Only_New_Peer_Requests_Prove_The_FortiGate_Is_Alive(int verdict, bool alive) =>
        Assert.Equal(alive, PeerMessageWindow.ProvesLiveness((PeerMessageWindow.Verdict)verdict));   // New, Retransmit (rejeu), Drop

    [Fact]
    public void Tcp_Queue_Byte_Cap_Drops_Beyond_The_Limit()
    {
        long queued = 0;
        int frame = 65_000;
        int accepted = 0;
        while (TcpIkeChannel.TryReserve(ref queued, frame, TcpIkeChannel.MaxQueuedBytes)) accepted++;
        Assert.True(queued <= TcpIkeChannel.MaxQueuedBytes);
        Assert.Equal((int)(TcpIkeChannel.MaxQueuedBytes / frame), accepted);
        Interlocked.Add(ref queued, -frame);   // le lecteur consomme une trame : une place se libère
        Assert.True(TcpIkeChannel.TryReserve(ref queued, frame, TcpIkeChannel.MaxQueuedBytes));
    }
}
