using System.Net;
using System.Net.Sockets;
using FortiVpnClient.Core.Ipc;

namespace FortiVpnClient.Tests.Ipc;

// Service et application reliés par un canal local de test (TCP en boucle locale) : l'hôte réécrit
// autour de IIpcListener doit se comporter comme avant (état à l'ouverture, journal, commandes).
public class VpnHostTests
{
    private sealed class LoopbackListener : IIpcListener
    {
        public readonly TcpListener Tcp = new(IPAddress.Loopback, 0);
        public LoopbackListener() => Tcp.Start();
        public int Port => ((IPEndPoint)Tcp.LocalEndpoint).Port;
        public string Description => "test";

        public async Task<IpcConnection> AcceptAsync(Action<string> refused, CancellationToken ct)
        {
            var c = await Tcp.AcceptTcpClientAsync(ct);
            return new IpcConnection(c.GetStream(), "test");
        }

        public void Dispose() => Tcp.Stop();
    }

    private sealed class LoopbackConnector(int port) : IIpcConnector
    {
        public async Task<Stream> ConnectAsync(CancellationToken ct)
        {
            var c = new TcpClient();
            await c.ConnectAsync(IPAddress.Loopback, port, ct);
            return c.GetStream();
        }
    }

    [Fact]
    public async Task Client_Receives_State_And_Log_Then_Commands_Work()
    {
        var listener = new LoopbackListener();
        var logs = new List<string>();
        var host = new VpnHost(listener, line => { lock (logs) logs.Add(line); }, managesProfiles: false);
        host.Start();

        using var client = new VpnServiceClient(new LoopbackConnector(listener.Port));
        var gotStatus = new TaskCompletionSource<IpcStatus>(TaskCreationOptions.RunContinuationsAsynchronously);
        var gotLog = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.StatusReceived += s => gotStatus.TrySetResult(s);
        client.LogReceived += l => gotLog.TrySetResult(l);
        client.Start();

        var status = await gotStatus.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Empty(status.Sessions);                     // aucune connexion active
        Assert.False(status.TestRunning);
        Assert.Contains("test", await gotLog.Task.WaitAsync(TimeSpan.FromSeconds(10)));   // « Moteur VPN démarré (test) »
        Assert.True(client.IsServiceAvailable);

        // Commandes sans effet ici, mais acceptées sans casser la liaison
        Assert.True(await client.SendAsync(new IpcRequest { Command = IpcCommand.DisconnectAll }));
        Assert.True(await client.SendAsync(new IpcRequest { Command = IpcCommand.Disconnect, ProfileId = Guid.NewGuid() }));

        // Hors Linux, les connexions ne sont pas gérées par le service : commande refusée et signalée
        Assert.True(await client.SendAsync(new IpcRequest { Command = IpcCommand.ListProfiles }));
        await WaitUntil(() => { lock (logs) return logs.Any(l => l.Contains("ListProfiles")); });

        // Les secrets d'une requête sont effacés après l'envoi
        var request = new IpcRequest { Command = IpcCommand.Status, Psk = new byte[] { 1, 2, 3 } };
        await client.SendAsync(request);
        Assert.Equal(new byte[3], request.Psk);

        await host.StopAsync();
    }

    private static async Task WaitUntil(Func<bool> condition)
    {
        for (int i = 0; i < 100 && !condition(); i++) await Task.Delay(50);
        Assert.True(condition());
    }
}
