using System.Net;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Tunnel;

namespace FortiVpnClient.Tests.Tunnel;

// Filtre des paquets déchiffrés (commun à la connexion et au test du tunnel)
public class InboundFilterTests
{
    private static readonly IPAddress Assigned = IPAddress.Parse("10.99.134.200");
    private static readonly Ipv4Subnet[] Split = { Ipv4Subnet.Parse("10.0.0.0/16") };
    private static readonly Ipv4Subnet[] Local = { Ipv4Subnet.Parse("192.168.1.0/24") };

    private static byte[] Packet(string src, string dst, int version = 4)
    {
        var p = new byte[28];
        p[0] = (byte)((version << 4) | 5);
        IPAddress.Parse(src).GetAddressBytes().CopyTo(p, 12);
        IPAddress.Parse(dst).GetAddressBytes().CopyTo(p, 16);
        return p;
    }

    [Fact]
    public void Split_Tunnel_Accepts_Site_Sources_To_Our_Address()
    {
        var f = new InboundFilter(Assigned, Split, Local);
        Assert.False(f.FullTunnel);
        Assert.True(f.Allows(Packet("10.0.5.1", "10.99.134.200")));
    }

    [Theory]
    [InlineData("8.8.8.8", "10.99.134.200")]        // source hors des réseaux du tunnel
    [InlineData("10.0.5.1", "10.99.134.201")]       // pas notre adresse
    [InlineData("192.168.1.1", "10.99.134.200")]    // la box (hors routes en split)
    public void Split_Tunnel_Refuses_Other_Packets(string src, string dst) =>
        Assert.False(new InboundFilter(Assigned, Split, Local).Allows(Packet(src, dst)));

    [Fact]
    public void Non_IPv4_Or_Truncated_Packets_Are_Refused()
    {
        var f = new InboundFilter(Assigned, Split);
        Assert.False(f.Allows(Packet("10.0.5.1", "10.99.134.200", version: 6)));
        Assert.False(f.Allows(Packet("10.0.5.1", "10.99.134.200")[..19]));
    }

    [Theory]
    [InlineData("0.1.2.3")]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.1.1")]
    [InlineData("224.0.0.251")]
    [InlineData("240.0.0.1")]
    [InlineData("255.255.255.255")]
    public void Reserved_Sources_Are_Always_Refused(string src)
    {
        // Même quand une route les couvre (tunnel complet ou route large)
        Assert.False(new InboundFilter(Assigned, RoutePlanner.FullTunnelRoutes).Allows(Packet(src, "10.99.134.200")));
        Assert.False(new InboundFilter(Assigned, new[] { Ipv4Subnet.Parse("0.0.0.0/1"), Ipv4Subnet.Parse("128.0.0.0/1") })
            .Allows(Packet(src, "10.99.134.200")));
    }

    [Fact]
    public void Full_Tunnel_Refuses_Sources_Inside_Local_Networks()
    {
        var f = new InboundFilter(Assigned, RoutePlanner.FullTunnelRoutes, Local);
        Assert.True(f.FullTunnel);
        Assert.False(f.Allows(Packet("192.168.1.1", "10.99.134.200")));   // la box ne passe jamais par le tunnel
        Assert.True(f.Allows(Packet("8.8.8.8", "10.99.134.200")));        // Internet, par le site
        Assert.True(f.Allows(Packet("10.0.5.1", "10.99.134.200")));
    }

    [Fact]
    public void Split_Tunnel_Overlapping_A_Local_Network_Keeps_Site_Sources()
    {
        // Hors tunnel complet, un réseau du site qui chevauche le réseau local (avertissement) reste joignable
        var f = new InboundFilter(Assigned, new[] { Ipv4Subnet.Parse("192.168.0.0/16") }, Local);
        Assert.True(f.Allows(Packet("192.168.1.10", "10.99.134.200")));
    }
}
