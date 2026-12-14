using System.Collections.Concurrent;
using FortiVpnClient.Core.Diagnostics;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Session;

namespace FortiVpnClient.Core.Ipc;

// Héberge les sessions VPN (une par connexion) et répond aux applications par un canal local :
//  - Windows : service (compte Système) ou appli portable en administrateur, pipe nommé sécurisé ;
//    les connexions et leurs secrets viennent du coffre de l'utilisateur, envoyés par l'application ;
//  - Linux : service fortivpnd (root), socket Unix ; les connexions sont dans le coffre root du
//    service (managesProfiles) et l'application ne voit jamais les secrets enregistrés.
// Messages de taille bornée, profils revalidés par le moteur, mêmes garde-fous de routes.
public sealed class VpnHost
{
    private const int MaxLogLines = 400;
    private const int MaxClients = 4;
    private const int MaxSessions = 8;

    private readonly IIpcListener _listener;
    private readonly Action<string>? _echo;          // copie du journal (console, journal systemd)
    private readonly bool _managesProfiles;          // Linux : coffre du service
    private readonly ConcurrentDictionary<Guid, VpnSession> _sessions = new();   // une session par connexion (profil)
    private readonly ConcurrentDictionary<int, Client> _clients = new();
    private readonly Queue<string> _recentLogs = new();
    private readonly object _logLock = new();
    private readonly SemaphoreSlim _commandLock = new(1, 1);
    private readonly CancellationTokenSource _cts = new();
    private int _nextClientId;
    private volatile bool _testRunning;
    private Task? _acceptTask, _tickTask;

    private sealed record Client(int Id, IpcConnection Connection, SemaphoreSlim WriteLock);

    // Avant chaque connexion : refus éventuel (Linux : connexion déjà lancée par la commande fortivpn)
    public Func<Guid, string?>? ConnectGuard { get; set; }

    // À chaque changement d'état d'une session (Linux : fichiers d'état partagés avec la commande)
    public event Action<Guid, VpnSession>? SessionChanged;

    // Windows (service ou appli portable)
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public VpnHost(string? trustedClientPath, Action<string>? echo = null)
        : this(new WindowsPipeListener(trustedClientPath, MaxClients), echo, managesProfiles: false) { }

    public VpnHost(IIpcListener listener, Action<string>? echo, bool managesProfiles)
    {
        _listener = listener;
        _echo = echo;
        _managesProfiles = managesProfiles;
    }

    public void Start()
    {
        Log(Loc.T($"Moteur VPN démarré ({_listener.Description})", $"VPN engine started ({_listener.Description})"));
        _acceptTask = Task.Run(() => AcceptLoopAsync(_cts.Token));
        _tickTask = Task.Run(() => TickLoopAsync(_cts.Token));
    }

    public async Task StopAsync()
    {
        await Task.WhenAll(_sessions.Values.Select(s => s.StopAsync(Loc.T("arrêt du service", "service stopping"))));
        _cts.Cancel();
        foreach (var c in _clients.Values) c.Connection.Dispose();
        _listener.Dispose();
        try { await Task.WhenAll(_acceptTask ?? Task.CompletedTask, _tickTask ?? Task.CompletedTask); }
        catch (Exception) { }
    }

    // ---------------------------------------------------------------- journal et état

    private void Log(string message)
    {
        string line = $"{DateTime.Now:HH:mm:ss}  {message}";
        lock (_logLock)
        {
            _recentLogs.Enqueue(line);
            while (_recentLogs.Count > MaxLogLines) _recentLogs.Dequeue();
        }
        _echo?.Invoke(line);
        _ = BroadcastAsync(new IpcEvent { Kind = IpcEventKind.Log, Log = line });
    }

    private bool AnyActive => _sessions.Values.Any(s => s.State != VpnState.Disconnected);

    // Connexions actives, et celles terminées sur un problème encore à montrer
    private IpcStatus Snapshot() => new()
    {
        TestRunning = _testRunning,
        Sessions = _sessions
            .Where(kv => kv.Value.State != VpnState.Disconnected || kv.Value.LastProblem is not null)
            .Select(kv =>
            {
                var s = kv.Value;
                var p = s.LastProblem;
                return new IpcSessionStatus
                {
                    ProfileId = kv.Key,
                    State = s.State.ToString(),
                    Description = s.Describe(),
                    ProfileName = s.ProfileName,
                    AssignedIp = s.AssignedIp,
                    Device = s.DeviceName,
                    ConnectedSince = s.ConnectedSince,
                    BytesSent = s.BytesSent,
                    BytesReceived = s.BytesReceived,
                    ProblemStage = p?.StageLabel,
                    ProblemCause = p?.Cause,
                    ProblemAdvice = p?.Advice,
                    ProblemIsError = s.LastProblemIsError,
                    ServerChanged = s.ServerIdentityChanged,
                    SecurityAlerts = s.SecurityAlerts
                };
            })
            .ToList()
    };

    // Session d'une connexion (créée au premier usage). Ses lignes de journal portent le nom de la connexion.
    private VpnSession SessionFor(Guid profileId) => _sessions.GetOrAdd(profileId, key =>
    {
        VpnSession? session = null;
        session = new VpnSession(message =>
            Log(session?.ProfileName is { } name ? $"[{name}] {message}" : message));
        session.StateChanged += () =>
        {
            SessionChanged?.Invoke(key, session);
            _ = BroadcastStatusAsync();
        };
        return session;
    });

    private Task BroadcastStatusAsync() =>
        BroadcastAsync(new IpcEvent { Kind = IpcEventKind.Status, Status = Snapshot() });

    private async Task BroadcastAsync(IpcEvent e)
    {
        foreach (var c in _clients.Values)
            await SendAsync(c, e);
    }

    private async Task SendAsync(Client c, IpcEvent e)
    {
        await c.WriteLock.WaitAsync();
        try { await IpcProtocol.WriteAsync(c.Connection.Stream, e, _cts.Token); }
        catch (Exception) { DropClient(c); }
        finally { c.WriteLock.Release(); }
    }

    // Compteurs en direct une fois connecté
    private async Task TickLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(1000, ct); } catch (OperationCanceledException) { break; }
            if (_sessions.Values.Any(s => s.State == VpnState.Connected) && !_clients.IsEmpty)
                await BroadcastStatusAsync();
        }
    }

    // ---------------------------------------------------------------- applications connectées

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            IpcConnection connection;
            try
            {
                connection = await _listener.AcceptAsync(Log, ct);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (Exception ex)
            {
                Log(Loc.T($"Canal local : {ex.Message}", $"Local channel: {ex.Message}"));
                try { await Task.Delay(2000, ct); } catch (OperationCanceledException) { break; }
                continue;
            }

            if (_clients.Count >= MaxClients)
            {
                connection.Dispose();
                continue;
            }

            var client = new Client(Interlocked.Increment(ref _nextClientId), connection, new SemaphoreSlim(1, 1));
            _clients[client.Id] = client;
            _ = Task.Run(() => ClientLoopAsync(client, ct));
        }
    }

    private async Task ClientLoopAsync(Client c, CancellationToken ct)
    {
        try
        {
            // À l'ouverture : l'état actuel, le journal récent, et les connexions (Linux)
            string[] logs;
            lock (_logLock) logs = _recentLogs.ToArray();
            await SendAsync(c, new IpcEvent { Kind = IpcEventKind.Status, Status = Snapshot() });
            foreach (var line in logs)
                await SendAsync(c, new IpcEvent { Kind = IpcEventKind.Log, Log = line });
            if (_managesProfiles)
                await SendProfilesAsync(c);

            while (!ct.IsCancellationRequested)
            {
                var request = await IpcProtocol.ReadAsync<IpcRequest>(c.Connection.Stream, ct);
                if (request is null) break;
                await HandleAsync(c, request);
            }
        }
        catch (Exception) { /* client parti ou message invalide : on ferme ce client */ }
        finally
        {
            DropClient(c);
        }
    }

    private void DropClient(Client c)
    {
        if (_clients.TryRemove(c.Id, out _))
            c.Connection.Dispose();
    }

    // ---------------------------------------------------------------- commandes

    private async Task HandleAsync(Client c, IpcRequest r)
    {
        if (r.Language is not null)
            Loc.Language = Loc.Parse(r.Language);   // langue choisie dans l'application

        switch (r.Command)
        {
            case IpcCommand.Status:
                r.Wipe();
                await SendAsync(c, new IpcEvent { Kind = IpcEventKind.Status, Status = Snapshot() });
                break;

            case IpcCommand.Connect:
                Connect(r);
                break;

            case IpcCommand.Disconnect when r.ProfileId is { } id:
                r.Wipe();
                if (_sessions.TryGetValue(id, out var target))
                    _ = Stop(target, Loc.T("demandée par l'utilisateur", "requested by the user"));
                break;

            case IpcCommand.DisconnectAll:
                r.Wipe();
                foreach (var s in _sessions.Values)
                    _ = Stop(s, Loc.T("demandée par l'utilisateur", "requested by the user"));
                break;

            case IpcCommand.TestIke:
            {
                var profile = ResolveProfile(r, out byte[]? psk, out byte[]? pwd);
                if (profile is null) break;
                if (!await RunTestAsync(r, () => IkeTunnelTest.RunAsync(profile, Log, psk, pwd)))
                {
                    if (psk is not null) Array.Clear(psk);   // test refusé : secrets effacés tout de suite
                    if (pwd is not null) Array.Clear(pwd);
                }
                break;
            }

            case IpcCommand.TestTun:
                r.Wipe();
                await RunTestAsync(r, () => TunTest.RunAsync(Log));
                break;

            case IpcCommand.ListProfiles when _managesProfiles:
                r.Wipe();
                await SendProfilesAsync(c);
                break;

            case IpcCommand.SaveProfile when _managesProfiles && r.Profile is not null:
                await SaveProfileAsync(c, r);
                break;

            case IpcCommand.ImportProfile when _managesProfiles && r.Profile is not null:
                await ImportProfileAsync(c, r);
                break;

            case IpcCommand.ExportProfile when _managesProfiles:
                await ExportProfileAsync(c, r);
                break;

            case IpcCommand.ImportBundle when _managesProfiles && r.BundleData is not null:
                await ImportBundleAsync(c, r);
                break;

            case IpcCommand.DeleteProfile when _managesProfiles && r.ProfileId is { } delId:
                r.Wipe();
                await DeleteProfileAsync(c, r.RequestId, delId);
                break;

            case IpcCommand.TrustServer when r.ProfileId is { } trustId:
                r.Wipe();
                TrustServer(trustId);
                break;

            default:
                r.Wipe();
                Log(Loc.T($"Commande invalide ignorée : {r.Command}", $"Invalid command ignored: {r.Command}"));
                break;
        }
    }

    // Profil et secrets à utiliser :
    //  - Windows : envoyés par l'application (coffre de l'utilisateur) ;
    //  - Linux : lus dans le coffre du service, d'après l'identifiant (l'application n'a pas les secrets).
    // Les secrets renvoyés appartiennent à l'appelant (effacés par la session ou le test).
    private VpnProfile? ResolveProfile(IpcRequest r, out byte[]? psk, out byte[]? password)
    {
        psk = null;
        password = null;
        if (!_managesProfiles)
        {
            psk = r.Psk;
            password = r.PasswordUtf16;
            if (r.Profile is null) r.Wipe();
            return r.Profile;
        }

        r.Wipe();   // jamais de secrets fournis par l'application dans ce mode
        Guid? id = r.ProfileId ?? r.Profile?.Id;
        var profile = id is { } x ? ProfileStore.LoadAll().FirstOrDefault(p => p.Id == x) : null;
        if (profile is null)
        {
            Log(Loc.T("Connexion inconnue du service : ignorée", "Connection unknown to the service: ignored"));
            return null;
        }
        try
        {
            psk = ProfileStore.LoadPsk(profile.Id);
            password = ProfileStore.LoadPassword(profile.Id);
        }
        catch (Exception ex)
        {
            if (psk is not null) Array.Clear(psk);
            Log(Loc.T($"Secrets de « {profile.Name} » illisibles : {ex.Message}", $"Secrets of \"{profile.Name}\" unreadable: {ex.Message}"));
            return null;
        }
        return profile;
    }

    private void Connect(IpcRequest r)
    {
        var profile = ResolveProfile(r, out byte[]? psk, out byte[]? pwd);
        if (profile is null) return;

        var session = SessionFor(profile.Id);
        string? refusal =
            _testRunning ? Loc.T("un test est en cours", "a test is running")
            : session.State != VpnState.Disconnected ? Loc.T("cette connexion est déjà active", "this connection is already active")
            : _sessions.Values.Count(s => s.State != VpnState.Disconnected) >= MaxSessions
                ? Loc.T($"{MaxSessions} connexions simultanées au plus", $"at most {MaxSessions} simultaneous connections")
            : ConnectGuard?.Invoke(profile.Id);
        if (refusal is not null)
        {
            if (psk is not null) Array.Clear(psk);
            if (pwd is not null) Array.Clear(pwd);
            Log(Loc.T($"Connexion « {profile.Name} » ignorée : {refusal}", $"Connection \"{profile.Name}\" ignored: {refusal}"));
            return;
        }
        // Les secrets passent à la session, qui les efface à la fin de la connexion
        _ = session.ConnectAsync(profile, psk, pwd);
    }

    // Connectée : déconnexion propre ; en cours de connexion : annulation
    private static Task Stop(VpnSession s, string reason) => s.State switch
    {
        VpnState.Connected => s.DisconnectAsync(reason),
        VpnState.Connecting => s.StopAsync(reason),
        _ => Task.CompletedTask
    };

    // ---------------------------------------------------------------- connexions du coffre du service (Linux)

    private async Task SendProfilesAsync(Client c)
    {
        List<VpnProfile> profiles;
        try { profiles = ProfileStore.LoadAll(); }
        catch (Exception ex)
        {
            Log(Loc.T($"Coffre illisible : {ex.Message}", $"Vault unreadable: {ex.Message}"));
            profiles = new();
        }
        // Pour chaque connexion : la PSK et le mot de passe sont-ils déjà saisis ? (coffre root, l'appli ne les voit pas)
        var missingPsk = profiles.Where(p => !ProfileStore.HasPsk(p.Id)).Select(p => p.Id).ToList();
        var missingPassword = profiles.Where(p => !ProfileStore.HasPassword(p.Id)).Select(p => p.Id).ToList();
        await SendAsync(c, new IpcEvent
        {
            Kind = IpcEventKind.Profiles, Profiles = profiles,
            MissingPsk = missingPsk, MissingPassword = missingPassword
        });
    }

    private async Task BroadcastProfilesAsync()
    {
        foreach (var c in _clients.Values)
            await SendProfilesAsync(c);
    }

    private async Task SaveProfileAsync(Client c, IpcRequest r)
    {
        var profile = r.Profile!;
        List<string>? errors = null;
        try
        {
            if (_sessions.TryGetValue(profile.Id, out var s) && s.State != VpnState.Disconnected)
                errors = new() { Loc.T("Déconnecte cette connexion avant de la modifier.", "Disconnect this connection before editing it.") };
            else
                ProfileStore.Save(profile, r.Psk, r.PasswordUtf16);
        }
        catch (ProfileValidationException ex) { errors = ex.Errors.ToList(); }
        catch (Exception ex) { errors = new() { ex.Message }; }
        finally { r.Wipe(); }

        if (errors is null)
            Log(Loc.T($"Connexion « {profile.Name} » enregistrée", $"Connection \"{profile.Name}\" saved"));
        await SendAsync(c, new IpcEvent { Kind = IpcEventKind.Result, RequestId = r.RequestId, Ok = errors is null, Errors = errors });
        if (errors is null) await BroadcastProfilesAsync();
    }

    // Import : enregistre un profil sans secrets (PSK et mot de passe saisis ensuite dans l'application)
    private async Task ImportProfileAsync(Client c, IpcRequest r)
    {
        var profile = r.Profile!;
        r.Wipe();
        List<string>? errors = null;
        try
        {
            var problems = ProfileStore.SaveMetadataOnly(profile);
            if (problems.Count > 0) errors = problems;
        }
        catch (Exception ex) { errors = new() { ex.Message }; }

        if (errors is null)
            Log(Loc.T($"Connexion « {profile.Name} » importée (PSK et mot de passe à saisir)", $"Connection \"{profile.Name}\" imported (PSK and password to enter)"));
        await SendAsync(c, new IpcEvent { Kind = IpcEventKind.Result, RequestId = r.RequestId, Ok = errors is null, Errors = errors });
        if (errors is null) await BroadcastProfilesAsync();
    }

    // Export (Linux) : le service lit la connexion et ses secrets dans son coffre root, construit le fichier
    // .fvpn chiffré avec le mot de passe fourni, et renvoie les octets à l'application (qui les écrit sur le disque).
    private async Task ExportProfileAsync(Client c, IpcRequest r)
    {
        Guid? id = r.ProfileId ?? r.Profile?.Id;
        string passphrase = r.Passphrase ?? "";
        List<string>? errors = null;
        byte[]? blob = null;
        byte[]? psk = null, pwd = null;
        try
        {
            var profile = id is { } x ? ProfileStore.LoadAll().FirstOrDefault(p => p.Id == x) : null;
            if (profile is null)
                errors = new() { Loc.T("Connexion inconnue du service.", "Connection unknown to the service.") };
            else if (!ProfileStore.HasPsk(profile.Id) || !ProfileStore.HasPassword(profile.Id))
                errors = new() { Loc.T("Cette connexion n'a pas encore sa PSK et son mot de passe.", "This connection does not have its PSK and password yet.") };
            else
            {
                psk = ProfileStore.LoadPsk(profile.Id);
                pwd = ProfileStore.LoadPassword(profile.Id);
                var item = new ExchangeItem { Profile = profile, Psk = psk, PasswordUtf16 = pwd };
                blob = ProfileExchange.Export(new[] { item }, passphrase);
                Log(Loc.T($"Connexion « {profile.Name} » exportée (fichier chiffré)", $"Connection \"{profile.Name}\" exported (encrypted file)"));
            }
        }
        catch (Exception ex) { errors = new() { ex.Message }; }
        finally
        {
            if (psk is not null) Array.Clear(psk);
            if (pwd is not null) Array.Clear(pwd);
            r.Wipe();
        }
        await SendAsync(c, new IpcEvent { Kind = IpcEventKind.Result, RequestId = r.RequestId, Ok = errors is null, Errors = errors, Blob = blob });
    }

    // Import (Linux) d'un fichier .fvpn : le service le déchiffre avec le mot de passe fourni et enregistre
    // chaque connexion AVEC ses secrets dans son coffre root. Une seule réponse (nombre importé ou erreurs).
    private async Task ImportBundleAsync(Client c, IpcRequest r)
    {
        byte[] data = r.BundleData!;
        string passphrase = r.Passphrase ?? "";
        List<string>? errors = null;
        int imported = 0;
        try
        {
            var items = ProfileExchange.Import(data, passphrase);
            try
            {
                foreach (var it in items)
                {
                    var e = ProfileStore.SaveWithSecrets(it.Profile, it.Psk, it.PasswordUtf16);
                    if (e.Count == 0) imported++;
                    else (errors ??= new()).AddRange(e.Select(x => Loc.T($"{it.Profile.Name} : {x}", $"{it.Profile.Name}: {x}")));
                }
            }
            finally { foreach (var it in items) it.Wipe(); }
            if (imported > 0)
                Log(Loc.T($"{imported} connexion(s) importée(s) avec leurs secrets", $"{imported} connection(s) imported with their secrets"));
        }
        catch (Exception ex) { errors = new() { ex.Message }; }
        finally { r.Wipe(); }

        await SendAsync(c, new IpcEvent { Kind = IpcEventKind.Result, RequestId = r.RequestId, Ok = errors is null && imported > 0, Errors = errors });
        if (imported > 0) await BroadcastProfilesAsync();
    }

    // L'utilisateur confirme que le FortiGate a légitimement changé (nouvelle adresse, remplacement)
    private void TrustServer(Guid id)
    {
        try
        {
            SessionFor(id).TrustNewServer(id);
            Log(Loc.T("🔒 Empreinte du FortiGate oubliée : la prochaine connexion réussie enregistrera le nouveau serveur",
                      "🔒 FortiGate fingerprint forgotten: the next successful connection will save the new server"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log(Loc.T($"⚠ Empreinte du FortiGate impossible à oublier : {ex.Message}", $"⚠ Cannot forget the FortiGate fingerprint: {ex.Message}"));
        }
    }

    private async Task DeleteProfileAsync(Client c, Guid? requestId, Guid id)
    {
        List<string>? errors = null;
        if (_sessions.TryGetValue(id, out var s) && s.State != VpnState.Disconnected)
            errors = new() { Loc.T("Déconnecte cette connexion avant de la supprimer.", "Disconnect this connection before deleting it.") };
        else
        {
            try
            {
                ProfileStore.Delete(id);
                _sessions.TryRemove(id, out _);
                try { Security.ServerPinStore.Machine.Forget(id); } catch (Exception) { }   // empreinte orpheline
            }
            catch (Exception ex) { errors = new() { ex.Message }; }
        }
        await SendAsync(c, new IpcEvent { Kind = IpcEventKind.Result, RequestId = requestId, Ok = errors is null, Errors = errors });
        if (errors is null)
        {
            await BroadcastProfilesAsync();
            await BroadcastStatusAsync();
        }
    }

    // ---------------------------------------------------------------- tests

    private async Task<bool> RunTestAsync(IpcRequest r, Func<Task> test)
    {
        if (AnyActive || !await _commandLock.WaitAsync(0))
        {
            r.Wipe();
            Log(Loc.T("Test ignoré : une connexion ou un autre test est en cours", "Test ignored: a connection or another test is running"));
            return false;
        }
        _testRunning = true;
        await BroadcastStatusAsync();
        _ = Task.Run(async () =>
        {
            try { await test(); }
            catch (Exception ex) { Log(Loc.T($"Erreur du test : {ex.Message}", $"Test error: {ex.Message}")); }
            finally
            {
                r.Wipe();
                _testRunning = false;
                _commandLock.Release();
                await BroadcastStatusAsync();
            }
        });
        return true;
    }
}
