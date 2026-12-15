using System.Net;
using System.Net.Sockets;
using FortiVpnClient.Core.Ipc;
using FortiVpnClient.Core.Updates;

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
        public string CallerId { get; init; } = IpcConnection.UnknownCaller;   // compte attribué aux clients

        public async Task<IpcConnection> AcceptAsync(Action<string> refused, CancellationToken ct)
        {
            var c = await Tcp.AcceptTcpClientAsync(ct);
            return new IpcConnection(c.GetStream(), "test", CallerId);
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

    // ---------------------------------------------------------------- mise à jour par le service

    // Faux service de mise à jour : annonce Checking, attend « Release », passe le point de non-retour, puis échoue
    // comme un assistant qui n'a pas pu arrêter le service
    private sealed class FakeUpdater : IInstalledUpdater
    {
        public readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Runs;
        public string? RequestedBy;

        public async Task RunAsync(string requestedBy, Func<Version, Task> beforeApply, Action<IpcUpdateStatus> report, CancellationToken ct)
        {
            Interlocked.Increment(ref Runs);
            RequestedBy = requestedBy;
            report(new IpcUpdateStatus { Stage = IpcUpdateStage.Checking });
            report(new IpcUpdateStatus { Stage = IpcUpdateStage.Downloading, Done = 5, Total = 10, Version = "9.9.9" });
            await Release.Task.WaitAsync(ct);
            await beforeApply(new Version(9, 9, 9));
            throw new UpdateInstallException("assistant en échec");
        }
    }

    private static (VpnHost Host, VpnServiceClient Client, List<IpcUpdateStatus> Updates) StartWithUpdater(IInstalledUpdater? updater)
    {
        var listener = new LoopbackListener { CallerId = "S-1-5-21-1-2-3-1001" };
        var host = new VpnHost(listener, null, managesProfiles: false) { Updater = updater };
        host.Start();
        var client = new VpnServiceClient(new LoopbackConnector(listener.Port));
        var updates = new List<IpcUpdateStatus>();
        client.UpdateReceived += u => { lock (updates) updates.Add(u); };
        client.Start();
        return (host, client, updates);
    }

    private static bool Has(List<IpcUpdateStatus> updates, Func<IpcUpdateStatus, bool> match)
    {
        lock (updates) return updates.Any(match);
    }

    [Fact]
    public async Task Mise_a_jour_refusee_sans_service_de_mise_a_jour()
    {
        var (host, client, updates) = StartWithUpdater(null);
        await WaitUntil(() => client.IsServiceAvailable);
        Assert.True(await client.SendAsync(new IpcRequest { Command = IpcCommand.InstallUpdate }));
        await WaitUntil(() => Has(updates, u => u.Stage == IpcUpdateStage.Failed && !string.IsNullOrEmpty(u.Error)));
        client.Dispose();
        await host.StopAsync();
    }

    [Fact]
    public async Task Mise_a_jour_une_seule_a_la_fois_etapes_transmises_et_echec_signale()
    {
        var updater = new FakeUpdater();
        var (host, client, updates) = StartWithUpdater(updater);
        await WaitUntil(() => client.IsServiceAvailable);

        Assert.True(await client.SendAsync(new IpcRequest { Command = IpcCommand.InstallUpdate }));
        await WaitUntil(() => Has(updates, u => u.Stage == IpcUpdateStage.Downloading && u.Total == 10));
        Assert.Contains("S-1-5-21-1-2-3-1001", updater.RequestedBy);

        // Deuxième demande pendant la première : refusée (déjà en cours), sans second lancement
        Assert.True(await client.SendAsync(new IpcRequest { Command = IpcCommand.InstallUpdate }));
        await WaitUntil(() => Has(updates, u => u.Stage == IpcUpdateStage.Failed));
        Assert.Equal(1, updater.Runs);

        // Point de non-retour puis échec de l'assistant : Applying puis Failed avec la raison
        updater.Release.SetResult();
        await WaitUntil(() => Has(updates, u => u.Stage == IpcUpdateStage.Applying && u.Version == "9.9.9"));
        await WaitUntil(() => Has(updates, u => u.Stage == IpcUpdateStage.Failed && u.Error == "assistant en échec"));

        // Juste après : nouvelle demande trop tôt pour un utilisateur (2 minutes)
        lock (updates) updates.Clear();
        Assert.True(await client.SendAsync(new IpcRequest { Command = IpcCommand.InstallUpdate }));
        await WaitUntil(() => Has(updates, u => u.Stage == IpcUpdateStage.Failed));
        Assert.Equal(1, updater.Runs);

        client.Dispose();
        await host.StopAsync();
    }

    [Fact]
    public async Task Mise_a_jour_annulee_avant_le_point_de_non_retour()
    {
        var updater = new FakeUpdater();
        var (host, client, updates) = StartWithUpdater(updater);
        await WaitUntil(() => client.IsServiceAvailable);

        Assert.True(await client.SendAsync(new IpcRequest { Command = IpcCommand.InstallUpdate }));
        await WaitUntil(() => Has(updates, u => u.Stage == IpcUpdateStage.Checking));
        Assert.True(await client.SendAsync(new IpcRequest { Command = IpcCommand.CancelUpdate }));
        await WaitUntil(() => Has(updates, u => u.Stage == IpcUpdateStage.Failed));
        Assert.False(Has(updates, u => u.Stage == IpcUpdateStage.Applying));

        client.Dispose();
        await host.StopAsync();
    }

    [Fact]
    public async Task Resultat_apres_redemarrage_envoye_aux_applications_qui_se_connectent()
    {
        var listener = new LoopbackListener { CallerId = "S-1-5-21-1-2-3-1001" };
        var host = new VpnHost(listener, null, managesProfiles: false);
        host.Start();
        host.PublishUpdateResult(new UpdateResult(UpdateOutcome.Failed, new Version(9, 9, 9), "le service ne démarre pas"));

        using var client = new VpnServiceClient(new LoopbackConnector(listener.Port));
        var got = new TaskCompletionSource<IpcUpdateStatus>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.UpdateReceived += u => got.TrySetResult(u);
        client.Start();
        var status = await got.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(IpcUpdateStage.Failed, status.Stage);
        Assert.Equal("9.9.9", status.Version);
        Assert.Equal("le service ne démarre pas", status.Error);
        await host.StopAsync();
    }

    private static async Task WaitUntil(Func<bool> condition)
    {
        for (int i = 0; i < 100 && !condition(); i++) await Task.Delay(50);
        Assert.True(condition());
    }
}
