using FortiVpnClient.Core.Security;

namespace FortiVpnClient.Tests.Security;

public class ServerPinTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "fvpn-pins-" + Guid.NewGuid().ToString("N"));
    private ServerPinStore Store() => new(Path.Combine(_dir, "pins.json"));
    private static ServerPin Pin(string address = "203.0.113.1", string identity = "IPv4 203.0.113.1", string server = "vpn.example.com") =>
        new(server, address, identity, DateTime.UtcNow);

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    [Fact]
    public void First_Connection_Has_No_Pin()
    {
        Assert.Equal(PinCheck.NoPin, Store().Check(Guid.NewGuid(), Pin()).Result);
    }

    [Fact]
    public void Same_Server_Matches_After_Save()
    {
        var id = Guid.NewGuid();
        Store().Save(id, Pin());
        Assert.Equal(PinCheck.Match, Store().Check(id, Pin()).Result);   // relu depuis le fichier
    }

    [Theory]
    [InlineData("198.51.100.9", "IPv4 203.0.113.1")]   // autre adresse (DNS piégé, faux Wi-Fi)
    [InlineData("203.0.113.1", "FQDN rogue.example")]  // autre identité annoncée
    public void Different_Address_Or_Identity_Is_Changed(string address, string identity)
    {
        var id = Guid.NewGuid();
        var store = Store();
        store.Save(id, Pin());
        var (result, known) = store.Check(id, Pin(address, identity));
        Assert.Equal(PinCheck.Changed, result);
        Assert.Equal("203.0.113.1", known!.Address);
    }

    [Fact]
    public void Editing_The_Server_In_The_Profile_Starts_Over()
    {
        var id = Guid.NewGuid();
        var store = Store();
        store.Save(id, Pin());
        Assert.Equal(PinCheck.NoPin, store.Check(id, Pin("198.51.100.9", "x", server: "vpn2.example.com")).Result);
    }

    [Fact]
    public void Forget_Removes_The_Pin()
    {
        var id = Guid.NewGuid();
        var store = Store();
        store.Save(id, Pin());
        Assert.True(store.Forget(id));
        Assert.Equal(PinCheck.NoPin, store.Check(id, Pin("198.51.100.9")).Result);
        Assert.False(store.Forget(id));
    }

    [Fact]
    public void Corrupted_File_Is_Treated_As_Empty()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(Path.Combine(_dir, "pins.json"), "{not json");
        Assert.Equal(PinCheck.NoPin, Store().Check(Guid.NewGuid(), Pin()).Result);
    }

    [Fact]
    public void Identity_Is_Described_Readably()
    {
        Assert.Equal("IPv4 203.0.113.1", ServerPinStore.DescribeIdentity(new byte[] { 1, 0, 0, 0, 203, 0, 113, 1 }));
        Assert.Equal("FQDN vpn.example.com",
            ServerPinStore.DescribeIdentity(new byte[] { 2, 0, 0, 0 }.Concat("vpn.example.com"u8.ToArray()).ToArray()));
        Assert.Equal("ID11 4142", ServerPinStore.DescribeIdentity(new byte[] { 11, 0, 0, 0, 0x41, 0x42 }));
        Assert.Equal("?", ServerPinStore.DescribeIdentity(null));
    }
}

public class AttackDetectorTests
{
    [Fact]
    public void Quiet_Network_Raises_Nothing()
    {
        var d = new AttackDetector();
        Assert.Null(d.Evaluate(0, 0, 0, 0));
        Assert.Null(d.Evaluate(1, 1, 0, 5000));   // 2 rejets : sous le seuil
        Assert.Equal(0, d.AlertCount);
    }

    [Fact]
    public void Burst_Of_Tampered_Or_Replayed_Packets_Raises_An_Alert()
    {
        var d = new AttackDetector();
        d.Evaluate(0, 0, 0, 0);
        var a = d.Evaluate(3, 2, 1, 5000);
        Assert.NotNull(a);
        Assert.Equal((3, 2, 1), (a!.Tampered, a.Replayed, a.ForgedIke));
        Assert.Equal(1, d.AlertCount);
    }

    [Fact]
    public void Alerts_Are_Rate_Limited()
    {
        var d = new AttackDetector();
        Assert.NotNull(d.Evaluate(10, 0, 0, 0));
        Assert.Null(d.Evaluate(20, 0, 0, 5000));                                  // pendant la pause
        Assert.NotNull(d.Evaluate(30, 0, 0, AttackDetector.CooldownMs + 1));      // après la pause
        Assert.Equal(2, d.AlertCount);
    }

    [Fact]
    public void Only_The_Increase_Counts()
    {
        var d = new AttackDetector();
        d.Evaluate(100, 0, 0, 0);                    // ancien cumul déjà signalé
        Assert.Null(d.Evaluate(101, 0, 0, 500_000)); // +1 seulement
    }
}
