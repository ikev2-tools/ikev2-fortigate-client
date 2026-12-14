using FortiVpnClient.Core.Diagnostics;

namespace FortiVpnClient.Tests.Diagnostics;

public class LogEntryTests
{
    [Fact]
    public void Success_Line_With_Profile()
    {
        var e = LogEntry.Parse("09:41:02  [Agence Nord] ✔ Connecté : routes 10.20.0.0/16");
        Assert.Equal("09:41:02", e.Time);
        Assert.Equal("Agence Nord", e.Profile);
        Assert.Equal(LogKind.Success, e.Kind);
        Assert.Equal("Connecté : routes 10.20.0.0/16", e.Message);
    }

    [Theory]
    [InlineData("10:00:00  ✖ Connection lost: timeout.", LogKind.Error)]
    [InlineData("10:00:00  [A] ⚠ DNS not set.", LogKind.Warning)]
    [InlineData("10:00:00  [A] Authentifié.", LogKind.Info)]
    [InlineData("10:00:00  [A] 🛡 Ce n'est pas le FortiGate habituel", LogKind.Security)]
    [InlineData("10:00:00  [A] 🔒 Empreinte enregistrée", LogKind.Success)]
    public void Kind_From_Marker(string line, LogKind expected) =>
        Assert.Equal(expected, LogEntry.Parse(line).Kind);

    [Fact]
    public void Indented_Line_Is_Detail()
    {
        var e = LogEntry.Parse("10:00:00     Sent 12 KB, received 40 KB");
        Assert.Equal(LogKind.Detail, e.Kind);
        Assert.Equal("Sent 12 KB, received 40 KB", e.Message);
        Assert.False(e.HasProfile);
    }

    [Fact]
    public void Line_Without_Time_Is_Kept()
    {
        var e = LogEntry.Parse("free text [x]");
        Assert.False(e.HasTime);
        Assert.Equal("free text [x]", e.Message);
        Assert.Equal(LogKind.Info, e.Kind);
    }

    [Fact]
    public void ToString_Returns_Original_Line()
    {
        const string line = "09:41:02  [B] ⚠ something";
        Assert.Equal(line, LogEntry.Parse(line).ToString());
    }

    [Fact]
    public void Brackets_Later_In_Message_Are_Not_A_Profile()
    {
        var e = LogEntry.Parse("10:00:00  Route [x] ignored");
        Assert.Null(e.Profile);
        Assert.Equal("Route [x] ignored", e.Message);
    }
}
