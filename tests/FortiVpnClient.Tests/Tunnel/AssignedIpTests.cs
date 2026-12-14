using System.Net;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Tunnel;

namespace FortiVpnClient.Tests.Tunnel;

public class AssignedIpTests
{
    private static readonly IPAddress Server = IPAddress.Parse("203.0.113.10");   // TEST-NET-3
    private static IPAddress Ip(string s) => IPAddress.Parse(s);

    [Theory]
    [InlineData("10.0.8.200")]
    [InlineData("172.16.0.5")]
    [InlineData("198.51.100.7")]
    public void Ordinary_Address_Is_Accepted(string ip) =>
        Assert.Null(RoutePlanner.CheckAssignedIp(Ip(ip), Server));

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("0.1.2.3")]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.10.1")]
    [InlineData("224.0.0.1")]
    [InlineData("239.255.255.250")]
    [InlineData("240.0.0.1")]
    [InlineData("255.255.255.255")]
    public void Special_Address_Is_Refused(string ip) =>
        Assert.NotNull(RoutePlanner.CheckAssignedIp(Ip(ip), Server));

    [Fact]
    public void Missing_Or_IPv6_Address_Is_Refused()
    {
        Assert.NotNull(RoutePlanner.CheckAssignedIp(null, Server));
        Assert.NotNull(RoutePlanner.CheckAssignedIp(Ip("2001:db8::1"), Server));
    }

    [Fact]
    public void Server_Address_Is_Refused() =>
        Assert.NotNull(RoutePlanner.CheckAssignedIp(Server, Server));

    [Fact]
    public void Address_Of_An_Active_Interface_Is_Refused()
    {
        var active = new List<(string, IPAddress)> { ("Wi-Fi", Ip("192.168.1.20")) };
        string? error = RoutePlanner.CheckAssignedIp(Ip("192.168.1.20"), Server, active);
        Assert.NotNull(error);
        Assert.Contains("Wi-Fi", error);
        Assert.Null(RoutePlanner.CheckAssignedIp(Ip("192.168.1.21"), Server, active));
    }

    [Fact]
    public void Address_Of_Another_Tunnel_Is_Refused()
    {
        var other = new TunnelClaim(Guid.NewGuid(), "Site B", Ip("198.51.100.1"), new[] { Ipv4Subnet.Parse("10.9.0.0/16") },
            Ip("10.0.8.200"));
        string? error = RoutePlanner.CheckAssignedIp(Ip("10.0.8.200"), Server, otherTunnels: new[] { other });
        Assert.NotNull(error);
        Assert.Contains("Site B", error);
    }

    [Fact]
    public void Active_Addresses_Are_Listed() =>
        Assert.All(RoutePlanner.ActiveAddresses(), a => Assert.Equal(System.Net.Sockets.AddressFamily.InterNetwork, a.Address.AddressFamily));
}

public class RouteCountTests
{
    private static readonly IPAddress Server = IPAddress.Parse("203.0.113.10");

    private static List<Ipv4Subnet> Nets(int count) =>
        Enumerable.Range(0, count).Select(i => Ipv4Subnet.Parse($"10.{i / 256}.{i % 256}.0/24")).ToList();

    [Fact]
    public void Up_To_The_Maximum_Is_Accepted()
    {
        var plan = RoutePlanner.Plan(Nets(RoutePlanner.MaxRoutes), null, Server, out var error);
        Assert.Null(error);
        Assert.Equal(RoutePlanner.MaxRoutes, plan!.Routes.Count);
    }

    [Fact]
    public void Too_Many_Routes_Are_Refused()
    {
        Assert.Null(RoutePlanner.Plan(Nets(RoutePlanner.MaxRoutes + 1), null, Server, out var error));
        Assert.Contains(RoutePlanner.MaxRoutes.ToString(), error);
        Assert.DoesNotContain("«", error);   // pas un conflit avec une autre connexion (conseil affiché adapté)
    }

    [Fact]
    public void Too_Many_Split_Routes_Are_Refused()
    {
        Assert.Null(RoutePlanner.Plan(new[] { Ipv4Subnet.Everything }, Nets(RoutePlanner.MaxRoutes + 1), Server, out var error));
        Assert.NotNull(error);
    }
}
