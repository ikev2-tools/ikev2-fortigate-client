using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using FortiVpnClient.Core.Ipc;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Ipc;

// Autorisations par compte : qui peut gérer / utiliser une connexion, places sur le canal local,
// et journal réservé au compte concerné.
public class AuthorizationTests
{
    private const string Alice = "uid:1000";
    private const string Bob = "uid:1001";

    [Theory]
    // administrateur : tout
    [InlineData(true, Alice, null, true)]
    [InlineData(true, Alice, Bob, true)]
    // propriétaire : sa connexion
    [InlineData(false, Alice, Alice, true)]
    // autre compte : refusé
    [InlineData(false, Alice, Bob, false)]
    // connexion partagée (ancienne, sans propriétaire) : administrateurs seulement
    [InlineData(false, Alice, null, false)]
    // compte non identifié : jamais propriétaire, même d'une connexion marquée « ? »
    [InlineData(false, IpcConnection.UnknownCaller, IpcConnection.UnknownCaller, false)]
    public void CanManage(bool isAdmin, string caller, string? owner, bool expected) =>
        Assert.Equal(expected, VpnHost.CanManage(isAdmin, caller, owner));

    [Theory]
    // Linux (coffre du service) : une connexion partagée est gérable par tout membre du groupe
    [InlineData(false, Alice, true, null, true)]
    // Windows (coffre par utilisateur) : une connexion partagée reste réservée aux administrateurs
    [InlineData(false, Alice, false, null, false)]
    // propriétaire : toujours, peu importe le coffre
    [InlineData(false, Alice, true, Alice, true)]
    // connexion d'un autre compte : jamais (même sur Linux, le partage ne concerne que les sans-propriétaire)
    [InlineData(false, Alice, true, Bob, false)]
    // compte non identifié : jamais, même pour une connexion partagée
    [InlineData(false, IpcConnection.UnknownCaller, true, null, false)]
    // administrateur : tout, partout
    [InlineData(true, "uid:0", true, Bob, true)]
    public void CanManageShared(bool isAdmin, string caller, bool managesProfiles, string? owner, bool expected) =>
        Assert.Equal(expected, VpnHost.CanManageShared(isAdmin, caller, managesProfiles, owner));

    [Theory]
    [InlineData(false, Alice, null, true)]    // partagée : tout membre peut s'y connecter
    [InlineData(false, Alice, Alice, true)]
    [InlineData(false, Alice, Bob, false)]
    [InlineData(true, Alice, Bob, true)]
    public void CanUse(bool isAdmin, string caller, string? owner, bool expected) =>
        Assert.Equal(expected, VpnHost.CanUse(isAdmin, caller, owner));

    [Fact]
    public void Owner_Comparison_Is_Exact()
    {
        Assert.False(VpnHost.CanManage(false, "uid:100", "uid:1000"));
        Assert.False(VpnHost.CanManage(false, "S-1-5-21-1-2-3-1001", "s-1-5-21-1-2-3-1001"));
    }

    [Fact]
    public void One_Account_Cannot_Fill_The_Channel()
    {
        var none = Array.Empty<(bool, string)>();
        Assert.True(VpnHost.MayAccept(false, Alice, none));

        // 2 connexions au plus par compte non administrateur
        var twoAlice = new[] { (false, Alice), (false, Alice) };
        Assert.False(VpnHost.MayAccept(false, Alice, twoAlice));
        Assert.True(VpnHost.MayAccept(false, Bob, twoAlice));
        Assert.True(VpnHost.MayAccept(true, Alice, twoAlice));   // administrateur : pas de limite par compte

        // Dernières places réservées aux administrateurs
        var six = Enumerable.Range(0, 6).Select(i => (false, $"uid:{2000 + i}")).ToArray();
        Assert.False(VpnHost.MayAccept(false, "uid:3000", six));
        Assert.True(VpnHost.MayAccept(true, "uid:0", six));

        var full = Enumerable.Range(0, 8).Select(i => (i < 6 ? false : true, $"uid:{2000 + i}")).ToArray();
        Assert.False(VpnHost.MayAccept(true, "uid:0", full));
    }

    [Fact]
    public void Profile_Owner_Json_Is_Backward_Compatible()
    {
        // Ancien profil (sans propriétaire) : relu tel quel, et réécrit sans champ Owner
        var legacy = JsonSerializer.Deserialize<VpnProfile>("""{"Id":"6d3c3b0e-8a7e-4f57-9a55-1f7d2b0c4e11","Name":"A","Server":"192.0.2.1","Identity":"alice","Subnets":[]}""")!;
        Assert.Null(legacy.Owner);
        Assert.DoesNotContain("Owner", JsonSerializer.Serialize(legacy));

        var owned = new VpnProfile { Name = "B", Server = "192.0.2.2", Owner = Alice };
        Assert.Equal(Alice, JsonSerializer.Deserialize<VpnProfile>(JsonSerializer.Serialize(owned))!.Owner);
    }

    [Theory]
    [InlineData("192.0.2.1", "alice", "192.0.2.1", "alice", false)]
    [InlineData("vpn.example.com", "alice", "VPN.example.com ", "Alice", false)]   // casse / espaces : même cible
    [InlineData("192.0.2.1", "alice", "198.51.100.7", "alice", true)]              // autre serveur
    [InlineData("192.0.2.1", "alice", "192.0.2.1", "bob", true)]                   // autre identifiant
    public void Server_Or_Identity_Change_Detected(string s1, string i1, string s2, string i2, bool expected)
    {
        var before = new VpnProfile { Server = s1, Identity = i1 };
        var after = new VpnProfile { Server = s2, Identity = i2 };
        Assert.Equal(expected, VpnProfile.SecretsTargetChanged(before, after));
    }

    // ---------------------------------------------------------------- journal par compte (canal de test)

    // Canal local de test : chaque connexion reçoit l'identité suivante de la file
    private sealed class IdentityListener : IIpcListener
    {
        private readonly TcpListener _tcp = new(IPAddress.Loopback, 0);
        private readonly Queue<(string Caller, bool Admin)> _identities;
        public IdentityListener(params (string, bool)[] identities)
        {
            _identities = new(identities);
            _tcp.Start();
        }
        public int Port => ((IPEndPoint)_tcp.LocalEndpoint).Port;
        public string Description => "test";

        public async Task<IpcConnection> AcceptAsync(Action<string> refused, CancellationToken ct)
        {
            var c = await _tcp.AcceptTcpClientAsync(ct);
            var (caller, admin) = _identities.Dequeue();
            return new IpcConnection(c.GetStream(), "test", caller, admin);
        }

        public void Dispose() => _tcp.Stop();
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
    public async Task Log_Lines_About_One_Account_Are_Not_Sent_To_Others()
    {
        var listener = new IdentityListener((Alice, false), (Bob, false), ("uid:0", true));
        var host = new VpnHost(listener, null, managesProfiles: false);
        host.Start();

        var logs = new Dictionary<string, List<string>> { [Alice] = new(), [Bob] = new(), ["root"] = new() };
        async Task<VpnServiceClient> Open(string key)
        {
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var client = new VpnServiceClient(new LoopbackConnector(listener.Port));
            client.LogReceived += l => { lock (logs) logs[key].Add(l); };
            client.StatusReceived += _ => ready.TrySetResult();
            client.Start();
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(10));
            return client;
        }

        // Ouverts l'un après l'autre : les identités sont distribuées dans l'ordre
        using var alice = await Open(Alice);
        using var bob = await Open(Bob);
        using var root = await Open("root");

        // Commande refusée d'Alice : signalée à Alice (et aux administrateurs), jamais à Bob
        Assert.True(await alice.SendAsync(new IpcRequest { Command = IpcCommand.ListProfiles }));
        await WaitUntil(() => { lock (logs) return logs[Alice].Any(l => l.Contains("ListProfiles")) && logs["root"].Any(l => l.Contains("ListProfiles")); });
        await Task.Delay(300);
        lock (logs) Assert.DoesNotContain(logs[Bob], l => l.Contains("ListProfiles"));

        // « Faire confiance » sur une connexion inconnue (non administrateur) : refusé, signalé à Bob seul
        Assert.True(await bob.SendAsync(new IpcRequest { Command = IpcCommand.TrustServer, ProfileId = Guid.NewGuid() }));
        await WaitUntil(() => { lock (logs) return logs[Bob].Any(l => l.Contains("⚠")); });
        lock (logs) Assert.DoesNotContain(logs[Alice], l => l.Contains("⚠"));

        await host.StopAsync();
    }

    private static async Task WaitUntil(Func<bool> condition)
    {
        for (int i = 0; i < 100 && !condition(); i++) await Task.Delay(50);
        Assert.True(condition());
    }
}
