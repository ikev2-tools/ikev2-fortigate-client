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

    // ---------------------------------------------------------------- application qui ne lit plus

    // Flux d'une application bloquée : aucune écriture n'aboutit (même annulée) tant qu'il n'est pas fermé
    private sealed class StuckStream : Stream
    {
        public readonly TaskCompletionSource Disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            await Disposed.Task.WaitAsync(ct);
            return 0;
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            await Disposed.Task;   // ignore l'annulation, comme un pipe dont l'autre bout ne lit plus
            throw new ObjectDisposedException(nameof(StuckStream));
        }

        protected override void Dispose(bool disposing)
        {
            Disposed.TrySetResult();
            base.Dispose(disposing);
        }
    }

    // Première application : bloquée ; les suivantes : canal TCP de test
    private sealed class StuckFirstListener : IIpcListener
    {
        private readonly LoopbackListener _tcp = new();
        private int _accepted;
        public readonly StuckStream Stuck = new();
        public int Port => _tcp.Port;
        public string Description => "test";

        public Task<IpcConnection> AcceptAsync(Action<string> refused, CancellationToken ct) =>
            Interlocked.Increment(ref _accepted) == 1
                ? Task.FromResult(new IpcConnection(Stuck, "stuck"))
                : _tcp.AcceptAsync(refused, ct);

        public void Dispose() => _tcp.Dispose();
    }

    private static (VpnServiceClient Client, List<IpcUpdateStatus> Updates) Reader(int port)
    {
        var client = new VpnServiceClient(new LoopbackConnector(port));
        var updates = new List<IpcUpdateStatus>();
        client.UpdateReceived += u => { lock (updates) updates.Add(u); };
        client.Start();
        return (client, updates);
    }

    private static UpdateResult Result(int i) => new(UpdateOutcome.Failed, new Version(9, 9, i), "échec " + i);

    [Fact]
    public async Task Une_application_qui_ne_lit_plus_ne_bloque_pas_les_autres()
    {
        var listener = new StuckFirstListener();
        var host = new VpnHost(listener, null, managesProfiles: false) { WriteTimeout = TimeSpan.FromMinutes(5) };
        host.Start();
        var (client, updates) = Reader(listener.Port);
        await WaitUntil(() => client.IsServiceAvailable);

        // L'application bloquée est toujours là (délai d'écriture long), mais les envois aux autres passent
        host.PublishUpdateResult(Result(1));
        await WaitUntil(() => Has(updates, u => u.Version == "9.9.1"));
        Assert.False(listener.Stuck.Disposed.Task.IsCompleted);

        client.Dispose();
        await host.StopAsync();
        Assert.True(listener.Stuck.Disposed.Task.IsCompleted);
    }

    [Fact]
    public async Task Une_application_bloquee_est_fermee_apres_le_delai_d_ecriture()
    {
        var listener = new StuckFirstListener();
        var host = new VpnHost(listener, null, managesProfiles: false) { WriteTimeout = TimeSpan.FromMilliseconds(300) };
        host.Start();
        await listener.Stuck.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(10));   // premier envoi (état) bloqué : fermée

        var (client, updates) = Reader(listener.Port);
        await WaitUntil(() => client.IsServiceAvailable);
        host.PublishUpdateResult(Result(2));
        await WaitUntil(() => Has(updates, u => u.Version == "9.9.2"));

        client.Dispose();
        await host.StopAsync();
    }

    [Fact]
    public async Task Une_application_dont_la_file_deborde_est_fermee()
    {
        var listener = new StuckFirstListener();
        var host = new VpnHost(listener, null, managesProfiles: false) { WriteTimeout = TimeSpan.FromMinutes(5), OutboxCapacity = 64 };
        host.Start();
        var (client, updates) = Reader(listener.Port);
        await WaitUntil(() => client.IsServiceAvailable);

        // Chaque résultat = une ligne de journal + une étape : la file de l'application bloquée déborde
        for (int i = 1; i <= 50; i++)
        {
            host.PublishUpdateResult(Result(i));
            await Task.Delay(5);
        }
        await listener.Stuck.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(10));
        await WaitUntil(() => Has(updates, u => u.Version == "9.9.50"));
        Assert.True(client.IsServiceAvailable);   // l'application qui lit reste connectée

        client.Dispose();
        await host.StopAsync();
    }

    // ---------------------------------------------------------------- limites (fonctions pures)

    [Fact]
    public void Tests_limites_a_un_toutes_les_30_secondes_pour_un_utilisateur()
    {
        var now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
        Assert.True(VpnHost.TestAllowed(false, null, now));
        Assert.False(VpnHost.TestAllowed(false, now.AddSeconds(-10), now));
        Assert.True(VpnHost.TestAllowed(false, now.AddSeconds(-30), now));
        Assert.True(VpnHost.TestAllowed(true, now.AddSeconds(-1), now));    // administrateur : pas de limite
        Assert.True(VpnHost.TestAllowed(false, now.AddMinutes(5), now));    // horloge reculée : pas de blocage
    }

    [Fact]
    public void Nombre_de_connexions_par_compte_limite()
    {
        Assert.Null(VpnHost.QuotaProblem(VpnHost.MaxProfilesPerOwner - 1, 1));
        Assert.NotNull(VpnHost.QuotaProblem(VpnHost.MaxProfilesPerOwner, 1));
    }

    [Fact]
    public void Liste_des_connexions_trop_grande_reduite_sous_la_limite_du_message()
    {
        const string Me = "uid:1000";
        var profiles = new List<FortiVpnClient.Core.Profiles.VpnProfile>();
        for (int i = 0; i < 400; i++)
            profiles.Add(new FortiVpnClient.Core.Profiles.VpnProfile
            {
                Name = $"Connexion {i:D3} " + new string('x', 40),
                Server = new string('s', 60) + ".example.com",
                Identity = new string('i', 100),
                Owner = i % 10 == 0 ? Me : i % 10 == 1 ? null : "uid:2000",   // 40 à moi, 40 partagées, 320 à un autre
                Subnets = new() { "10.0.0.0/8", "192.168.1.0/24" }
            });
        var mine = profiles.Where(p => p.Owner == Me).Select(p => p.Id).ToHashSet();
        var e = new IpcEvent
        {
            Kind = IpcEventKind.Profiles, Profiles = profiles.ToList(),
            MissingPsk = profiles.Select(p => p.Id).ToList(), MissingPassword = profiles.Select(p => p.Id).ToList(),
            ReadOnlyProfiles = profiles.Where(p => p.Owner is null).Select(p => p.Id).ToList()
        };
        Assert.True(IpcProtocol.MeasureBytes(e) > IpcProtocol.MaxMessageBytes);

        int removed = VpnHost.FitProfilesEvent(e, Me);

        Assert.True(removed > 0);
        Assert.Equal(400, e.Profiles!.Count + removed);
        Assert.True(IpcProtocol.MeasureBytes(e) <= IpcProtocol.MaxMessageBytes);
        Assert.All(e.MissingPsk!, id => Assert.Contains(e.Profiles, p => p.Id == id));   // listes cohérentes
        Assert.All(e.ReadOnlyProfiles!, id => Assert.Contains(e.Profiles, p => p.Id == id));
        // Retirées d abord : celles des autres comptes ; celles de ce compte et les partagées sont gardées
        Assert.Equal(40, e.Profiles.Count(p => mine.Contains(p.Id)));
        Assert.Equal(40, e.Profiles.Count(p => p.Owner is null));
    }

    [Fact]
    public void Liste_normale_inchangee()
    {
        var e = new IpcEvent { Kind = IpcEventKind.Profiles, Profiles = new() { new() { Name = "A", Server = "192.0.2.1" } } };
        Assert.Equal(0, VpnHost.FitProfilesEvent(e, "uid:1000"));
        Assert.Single(e.Profiles!);
    }

    [Fact]
    public void Refus_de_connexion_journalises_une_fois_par_minute_et_par_programme()
    {
        var now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
        var limiter = new RefusalLogLimiter(TimeSpan.FromMinutes(1), () => now);
        Assert.Equal("refus", limiter.Filter("a.exe", "refus"));
        for (int i = 0; i < 100; i++) Assert.Null(limiter.Filter("a.exe", "refus"));
        Assert.Equal("autre", limiter.Filter("b.exe", "autre"));   // un autre programme n'est pas tu
        now = now.AddMinutes(1);
        Assert.Contains("100", limiter.Filter("a.exe", "refus"));   // nombre de refus tus indiqué
    }

    private static async Task WaitUntil(Func<bool> condition)
    {
        for (int i = 0; i < 100 && !condition(); i++) await Task.Delay(50);
        Assert.True(condition());
    }
}
