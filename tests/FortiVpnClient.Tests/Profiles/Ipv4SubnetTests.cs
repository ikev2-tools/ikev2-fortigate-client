using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Profiles;

public class Ipv4SubnetTests
{
    [Theory]
    [InlineData("10.0.0.0/24", "10.0.0.0/24", "10.0.0.0", "10.0.0.255")]
    [InlineData(" 10.0.0.77/24 ", "10.0.0.0/24", "10.0.0.0", "10.0.0.255")]   // normalisé
    [InlineData("172.16.0.0/12", "172.16.0.0/12", "172.16.0.0", "172.31.255.255")]
    [InlineData("10.1.2.3/32", "10.1.2.3/32", "10.1.2.3", "10.1.2.3")]
    public void Parse_valide(string input, string expected, string start, string end)
    {
        var s = Ipv4Subnet.Parse(input);
        Assert.Equal(expected, s.ToString());
        Assert.Equal(start, s.Start.ToString());
        Assert.Equal(end, s.End.ToString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("10.0.0.0")]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.0/0")]
    [InlineData("10.0.0/24")]
    [InlineData("::1/64")]
    [InlineData("10.0.0.0/24'; Remove-Item C:\\")]   // injection PowerShell refusée
    public void Parse_invalide(string input)
    {
        Assert.False(Ipv4Subnet.TryParse(input, out _, out var error));
        Assert.NotNull(error);
    }

    [Fact]
    public void Chevauchement()
    {
        Assert.True(Ipv4Subnet.Parse("10.0.0.0/16").Overlaps(Ipv4Subnet.Parse("10.0.5.0/24")));
        Assert.False(Ipv4Subnet.Parse("10.0.0.0/24").Overlaps(Ipv4Subnet.Parse("10.0.1.0/24")));
    }
}
