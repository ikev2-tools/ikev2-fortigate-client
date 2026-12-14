using System.Net;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Profiles;

public class Ipv4SubnetRangeTests
{
    private static string[] Range(string start, string end) =>
        Ipv4Subnet.FromRange(IPAddress.Parse(start), IPAddress.Parse(end)).Select(s => s.ToString()).ToArray();

    [Fact]
    public void Plage_alignee_donne_un_seul_bloc() =>
        Assert.Equal(new[] { "10.0.0.0/24" }, Range("10.0.0.0", "10.0.0.255"));

    [Fact]
    public void Plage_non_alignee_est_decoupee() =>
        Assert.Equal(new[] { "10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/30" }, Range("10.0.0.1", "10.0.0.7"));

    [Fact]
    public void Tout_internet() =>
        Assert.Equal(new[] { "0.0.0.0/0" }, Range("0.0.0.0", "255.255.255.255"));

    [Fact]
    public void Une_seule_adresse() =>
        Assert.Equal(new[] { "10.9.9.9/32" }, Range("10.9.9.9", "10.9.9.9"));

    [Fact]
    public void Contains()
    {
        var s = Ipv4Subnet.Parse("10.0.0.0/24");
        Assert.True(s.Contains(IPAddress.Parse("10.0.0.42")));
        Assert.False(s.Contains(IPAddress.Parse("10.0.1.1")));
    }
}
