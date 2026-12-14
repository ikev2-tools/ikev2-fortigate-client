using System.Net;
using System.Text;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Tunnel;

namespace FortiVpnClient.Tests.Ike;

// DNS reçu en Config Mode (INTERNAL_IP4_DNS = 3, INTERNAL_DNS_DOMAIN = 25). Adresses de documentation (RFC 5737).
public class DnsConfigTests
{
    private static byte[] Cp(params (ushort Type, byte[] Value)[] attrs)
    {
        var b = new List<byte> { 2, 0, 0, 0 };   // CFG_REPLY
        foreach (var (type, value) in attrs)
        {
            b.Add((byte)(type >> 8)); b.Add((byte)type);
            b.Add((byte)(value.Length >> 8)); b.Add((byte)value.Length);
            b.AddRange(value);
        }
        return b.ToArray();
    }

    private static (ushort, byte[]) Dns(string ip) => (3, IPAddress.Parse(ip).GetAddressBytes());
    private static (ushort, byte[]) Domain(string d) => (25, Encoding.ASCII.GetBytes(d));

    [Fact]
    public void Servers_AndDomain_Parsed()
    {
        var (servers, domain) = IkeLogin.ParseDns(Cp(Dns("192.0.2.53"), Dns("192.0.2.54"), Domain("Corp.Example.")));
        Assert.Equal(new[] { "192.0.2.53", "192.0.2.54" }, servers.Select(s => s.ToString()));
        Assert.Equal("corp.example", domain);
    }

    [Fact]
    public void Unusable_And_Duplicate_Servers_Ignored_MaxThree()
    {
        var (servers, _) = IkeLogin.ParseDns(Cp(
            Dns("0.0.0.0"), Dns("127.0.0.1"), Dns("224.0.0.1"), Dns("255.255.255.255"),
            Dns("192.0.2.1"), Dns("192.0.2.1"), Dns("192.0.2.2"), Dns("192.0.2.3"), Dns("192.0.2.4")));
        Assert.Equal(new[] { "192.0.2.1", "192.0.2.2", "192.0.2.3" }, servers.Select(s => s.ToString()));
    }

    [Theory]
    [InlineData("corp'; Remove-Item C:\\ -Recurse #")]
    [InlineData("a b.example")]
    [InlineData("-bad.example")]
    [InlineData("x$(reboot).example")]
    [InlineData("")]
    public void Dangerous_Or_Invalid_Domain_Rejected(string d)
    {
        var (_, domain) = IkeLogin.ParseDns(Cp(Dns("192.0.2.53"), Domain(d)));
        Assert.Null(domain);
    }

    [Fact]
    public void Truncated_Attribute_DoesNotThrow()
    {
        var cp = Cp(Dns("192.0.2.53"));
        var (servers, _) = IkeLogin.ParseDns(cp[..^2]);
        Assert.Empty(servers);
    }

    [Fact]
    public void Only_Servers_Inside_The_Tunnel_Are_Used()
    {
        var routes = new[] { Ipv4Subnet.Parse("192.0.2.0/24") };
        var offered = new[] { IPAddress.Parse("192.0.2.53"), IPAddress.Parse("198.51.100.53") };
        Assert.Equal(new[] { IPAddress.Parse("192.0.2.53") }, DnsConfigurator.Reachable(offered, routes));
        Assert.Empty(DnsConfigurator.Reachable(new[] { IPAddress.Parse("198.51.100.53") }, routes));
    }
}
