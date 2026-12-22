using System.Net;
using FortiVpnClient.Core.Security;
using FortiVpnClient.Core.Session;

namespace FortiVpnClient.Tests.Session;

// Vérification d'empreinte commune à la connexion et au « Test IKE » : le mot de passe (réponse MSCHAPv2) ne
// part jamais vers un FortiGate qui n'est pas celui d'habitude, ni quand les empreintes sont illisibles
public class ServerPinGuardTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "fvpn-guard-" + Guid.NewGuid().ToString("N"));
    private string PinPath => Path.Combine(_dir, "pins.json");
    private ServerPinStore Store() => new(PinPath);
    private static readonly IPAddress Usual = IPAddress.Parse("203.0.113.1");
    private static ServerPin Pin(IPAddress address) =>
        ServerPinGuard.Observe("vpn.example.com", address, new byte[] { 1, 0, 0, 0, 203, 0, 113, 1 });

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    private static Task<(int Result, PinCheck Pin)> Run(ServerPinStore store, Guid id, ServerPin observed,
        Action onSend, Action? onBlocked = null) =>
        ServerPinGuard.SendPasswordAsync(store, id, observed, ConnectStage.PskAuth, _ => { },
            () => { onSend(); return Task.FromResult(42); }, onBlocked);

    [Fact]
    public async Task Changed_Server_Blocks_Before_Sending_The_Password()
    {
        var id = Guid.NewGuid();
        Store().Save(id, Pin(Usual));
        bool sent = false, blocked = false;

        var ex = await Assert.ThrowsAsync<DiagnosisException>(() =>
            Run(Store(), id, Pin(IPAddress.Parse("198.51.100.9")), () => sent = true, () => blocked = true));

        Assert.False(sent);
        Assert.True(blocked);
        Assert.Equal(ConnectStage.PskAuth, ex.Diagnosis.Stage);
    }

    [Fact]
    public async Task Unreadable_Store_Blocks_Before_Sending_The_Password()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(PinPath, "{ not json");
        bool sent = false, blocked = false;

        await Assert.ThrowsAsync<DiagnosisException>(() =>
            Run(Store(), Guid.NewGuid(), Pin(Usual), () => sent = true, () => blocked = true));

        Assert.False(sent);
        Assert.True(blocked);
    }

    [Fact]
    public async Task Known_Server_Sends_The_Password()
    {
        var id = Guid.NewGuid();
        Store().Save(id, Pin(Usual));
        bool sent = false;

        var (result, pin) = await Run(Store(), id, Pin(Usual), () => sent = true);

        Assert.True(sent);
        Assert.Equal(42, result);
        Assert.Equal(PinCheck.Match, pin);
    }

    [Fact]
    public async Task First_Contact_Sends_But_Never_Records_A_Pin()
    {
        // Le guard ne fait jamais confiance tout seul : l'enregistrement est réservé à une vraie connexion réussie
        var id = Guid.NewGuid();
        bool sent = false;

        var (_, pin) = await Run(Store(), id, Pin(Usual), () => sent = true);

        Assert.True(sent);
        Assert.Equal(PinCheck.NoPin, pin);
        Assert.Equal(PinCheck.NoPin, Store().Check(id, Pin(IPAddress.Parse("198.51.100.9"))).Result);
    }
}
