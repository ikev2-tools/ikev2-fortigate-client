using System.Collections.Concurrent;
using System.Threading.Channels;
using FortiVpnClient.Core.Diagnostics;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Session;
using FortiVpnClient.Core.Updates;

namespace FortiVpnClient.Core.Ipc;

// Héberge les sessions VPN (une par connexion) et répond aux applications par un canal local :
//  - Windows : service (compte Système) ou appli portable en administrateur, pipe nommé sécurisé ;
//    les connexions et leurs secrets viennent du coffre de l'utilisateur, envoyés par l'application ;
//  - Linux : service fortivpnd (root), socket Unix ; les connexions sont dans le coffre root du
//    service (managesProfiles) et l'application ne voit jamais les secrets enregistrés.
// Messages de taille bornée, profils revalidés par le moteur, mêmes garde-fous de routes.
//
// Autorisations par compte (identifié par le système, voir IpcConnection) :
//  - administrateur (Système, admin élevé, root) : tout ;
//  - utilisateur : gère (modifie, exporte, supprime, fait confiance) les connexions qu'il a créées ou importées ;
//    il gère aussi les connexions « partagées » (sans propriétaire : créées en ligne de commande par root, ou
//    avant cette règle) — Linux seulement, car le socket du service est réservé à root et au groupe « fortivpn » :
//    en être membre, c'est déjà appartenir au groupe de confiance. Modifier une partagée la laisse partagée.
//    Il ne voit ni l'état, ni le journal des connexions des autres.
//  - Windows : les connexions sont dans le coffre de chaque utilisateur ; une session appartient au compte qui l'a lancée.
public sealed class VpnHost
{
    private const int MaxLogLines = 400;
    private const int MaxClients = 8;               // applications connectées en même temps
    private const int MaxClientsPerCaller = 2;      // par compte non administrateur (un compte ne bloque pas les autres)
    private const int AdminReservedClients = 2;     // places toujours libres pour un administrateur
    private const int MaxSessions = 8;
    internal const int MaxProfilesPerOwner = 50;     // Linux : connexions par compte non administrateur
    internal static readonly TimeSpan TestInterval = TimeSpan.FromSeconds(30);   // tests (TUN, IKE) : un par compte toutes les 30 s

    // Envois vers une application : file bornée par client, écrite par une tâche à part. Une application qui ne lit
    // plus ne bloque jamais les autres : file pleine ou écriture bloquée trop longtemps → cette application est fermée.
    internal TimeSpan WriteTimeout { get; init; } = TimeSpan.FromSeconds(5);
    internal int OutboxCapacity { get; init; } = MaxLogLines + 112;   // le journal récent envoyé à l'ouverture y tient

    private readonly IIpcListener _listener;
    private readonly Action<string>? _echo;          // copie du journal (console, journal systemd)
    private readonly bool _managesProfiles;          // Linux : coffre du service
    private readonly ConcurrentDictionary<Guid, VpnSession> _sessions = new();   // une session par connexion (profil)
    private readonly ConcurrentDictionary<int, Client> _clients = new();
    // Propriétaire connu de chaque connexion (null = partagée). Absente = inconnue : visible des administrateurs seulement.
    //  - Linux : propriétaire du profil (coffre du service) ; Windows : compte qui a lancé la session.
    private readonly ConcurrentDictionary<Guid, string?> _owners = new();
    private readonly ConcurrentDictionary<Guid, string> _startedBy = new();   // compte qui a lancé la session
    private readonly Queue<LogLine> _recentLogs = new();
    private readonly object _logLock = new();
    private readonly object _acceptLock = new();
    private readonly SemaphoreSlim _commandLock = new(1, 1);
    private readonly ConcurrentDictionary<string, DateTime> _lastTestUtc = new();   // dernier test lancé, par compte
    private readonly CancellationTokenSource _cts = new();
    private int _nextClientId;
    private volatile bool _testRunning;
    private Task? _acceptTask, _tickTask;

    private sealed class Client(int id, IpcConnection connection, int outboxCapacity)
    {
        public int Id { get; } = id;
        public IpcConnection Connection { get; } = connection;
        // Messages à envoyer, dans l'ordre ; lus par une seule tâche (WriterLoopAsync)
        public Channel<IpcEvent> Outbox { get; } = Channel.CreateBounded<IpcEvent>(new BoundedChannelOptions(outboxCapacity)
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait   // TryWrite échoue quand la file est pleine : le client est alors fermé
        });
        public string CallerId => Connection.CallerId;
        public bool IsAdmin => Connection.IsAdmin;
    }

    // Ligne du journal et son public : About = connexion concernée, Caller = compte seul destinataire (null = tous)
    private sealed record LogLine(string Text, Guid? About, string? Caller);
    private const string AdminsOnly = "#admin";   // Caller d'une ligne réservée aux administrateurs (aucun compte n'a cet identifiant)

    // Avant chaque connexion : refus éventuel (Linux : connexion déjà lancée par la commande fortivpn)
    public Func<Guid, string?>? ConnectGuard { get; set; }

    // Service Windows installé : mise à jour faite par le service à la demande d'une application (InstallUpdate).
    // null (appli portable, mode console, Linux) : commande refusée.
    public IInstalledUpdater? Updater { get; set; }

    private readonly object _updateLock = new();
    private bool _updateRunning;
    private volatile bool _updateApplying;              // connexions coupées, le service va s'arrêter : plus de connexion
    private DateTime? _lastUpdateRequestUtc;
    private string? _updateRequester;
    private CancellationTokenSource? _updateCancel;
    private IpcUpdateStatus? _updateStatus;             // dernière étape annoncée
    private IpcUpdateStatus? _restartResult;            // résultat de la mise à jour qui a (re)démarré ce service
    private DateTime _restartResultUtc;
    private DateTime _lastProgressUtc;

    // À chaque changement d'état d'une session (Linux : fichiers d'état partagés avec la commande)
    public event Action<Guid, VpnSession>? SessionChanged;

    // Windows (service ou appli portable). Instances du pipe : clients + une en attente + une en cours de refus.
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public VpnHost(string? trustedClientPath, Action<string>? echo = null)
        : this(new WindowsPipeListener(trustedClientPath, MaxClients + 2), echo, managesProfiles: false) { }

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
        foreach (var c in _clients.Values) DropClient(c);
        _listener.Dispose();
        try { await Task.WhenAll(_acceptTask ?? Task.CompletedTask, _tickTask ?? Task.CompletedTask); }
        catch (Exception) { }
    }

    // ---------------------------------------------------------------- autorisations (fonctions pures, testées)

    // Gérer une connexion (modifier, exporter, supprimer, faire confiance au serveur) :
    // administrateur, ou propriétaire. Une connexion sans propriétaire (ancienne) : administrateurs seulement.
    public static bool CanManage(bool isAdmin, string callerId, string? owner) =>
        isAdmin || (owner is not null && callerId != IpcConnection.UnknownCaller && string.Equals(owner, callerId, StringComparison.Ordinal));

    // Gérer, coffre du service (Linux) : comme CanManage, plus les connexions partagées (sans propriétaire)
    // gérables par tout membre du groupe. Le socket du service n'est joignable que par root et le groupe
    // « fortivpn » (droits 660, pair revérifié) : atteindre le service, c'est déjà être dans ce groupe de
    // confiance. Une connexion partagée modifiée reste partagée (son propriétaire ne change pas).
    // Windows (managesProfiles = false) : inchangé, administrateur ou propriétaire seulement.
    public static bool CanManageShared(bool isAdmin, string callerId, bool managesProfiles, string? owner) =>
        CanManage(isAdmin, callerId, owner)
        || (managesProfiles && owner is null && callerId != IpcConnection.UnknownCaller);

    // Utiliser une connexion (connecter, déconnecter, voir son état et son journal) :
    // comme CanManage, plus les connexions sans propriétaire (partagées entre les utilisateurs de l'ordinateur).
    public static bool CanUse(bool isAdmin, string callerId, string? owner) =>
        owner is null || CanManage(isAdmin, callerId, owner);

    // Gérer, pour ce service (tient compte du coffre Linux et du partage de groupe)
    private bool CanManageHere(Client c, string? owner) =>
        CanManageShared(c.IsAdmin, c.CallerId, _managesProfiles, owner);

    // Session ou ligne de journal visible par ce client (propriétaire inconnu : administrateurs seulement)
    private bool CanSee(Client c, Guid id) =>
        c.IsAdmin || (_owners.TryGetValue(id, out var owner) && CanUse(false, c.CallerId, owner));

    private bool CanSee(Client c, LogLine l) =>
        c.IsAdmin || ((l.Caller is null || l.Caller == c.CallerId) && (l.About is not { } id || CanSee(c, id)));

    // Refus : la connexion appartient à un autre compte (ou est partagée et réservée aux administrateurs).
    // Linux : indique la commande à lancer en root (sudo fortivpn <commande> <nom>).
    private string Denied(VpnProfile? profile, string? owner, string sudoCommand)
    {
        string fr = owner is null
            ? "Cette connexion est partagée entre les utilisateurs de l'ordinateur : seul un administrateur peut la modifier, l'exporter ou la supprimer."
            : "Cette connexion appartient à un autre utilisateur de l'ordinateur.";
        string en = owner is null
            ? "This connection is shared between the users of this computer: only an administrator can edit, export or delete it."
            : "This connection belongs to another user of this computer.";
        if (_managesProfiles && OperatingSystem.IsLinux())
        {
            // Nom montré seulement pour une connexion partagée (celle d'un autre compte reste cachée)
            string name = (owner is null ? profile?.Name : null) ?? Loc.T("<nom>", "<name>");
            fr += $" Administrateur : sudo fortivpn {sudoCommand} \"{name}\"";
            en += $" Administrator: sudo fortivpn {sudoCommand} \"{name}\"";
        }
        return Loc.T(fr, en);
    }

    // Linux : propriétaire du profil, mémorisé pour filtrer l'état et le journal
    private VpnProfile Remember(VpnProfile p)
    {
        _owners[p.Id] = p.Owner;
        return p;
    }

    // Linux : lecture du coffre du service pour une connexion (remplaçable par les tests).
    // Secrets : null = absent du coffre ; tableaux à effacer par l'appelant.
    internal Func<Guid, VpnProfile?> VaultProfile { get; init; } = id => ProfileStore.LoadAll().FirstOrDefault(x => x.Id == id);
    internal Func<Guid, byte[]?> VaultPsk { get; init; } = id => ProfileStore.HasPsk(id) ? ProfileStore.LoadPsk(id) : null;
    internal Func<Guid, byte[]?> VaultPassword { get; init; } = id => ProfileStore.HasPassword(id) ? ProfileStore.LoadPassword(id) : null;

    private VpnProfile? LoadProfile(Guid id)
    {
        var p = VaultProfile(id);
        return p is null ? null : Remember(p);
    }

    // ---------------------------------------------------------------- journal et état

    private void Log(string message, Guid? about = null, string? caller = null)
    {
        var line = new LogLine($"{DateTime.Now:HH:mm:ss}  {message}", about, caller);
        lock (_logLock)
        {
            _recentLogs.Enqueue(line);
            while (_recentLogs.Count > MaxLogLines) _recentLogs.Dequeue();
        }
        _echo?.Invoke(line.Text);
        BroadcastLog(line);
    }

    private void BroadcastLog(LogLine line)
    {
        var e = new IpcEvent { Kind = IpcEventKind.Log, Log = line.Text };
        foreach (var c in _clients.Values)
            if (CanSee(c, line))
                Send(c, e);
    }

    private bool AnyActive => _sessions.Values.Any(s => s.State != VpnState.Disconnected);

    // Connexions actives, et celles terminées sur un problème encore à montrer (celles que ce client peut voir)
    private IpcStatus Snapshot(Client c) => new()
    {
        TestRunning = _testRunning,
        Sessions = _sessions
            .Where(kv => kv.Value.State != VpnState.Disconnected || kv.Value.LastProblem is not null)
            .Where(kv => CanSee(c, kv.Key))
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
                    SecurityAlerts = s.SecurityAlerts,
                    FullTunnel = s.FullTunnel
                };
            })
            .ToList()
    };

    // Session d'une connexion (créée au premier usage). Ses lignes de journal portent le nom de la connexion
    // et ne sont envoyées qu'aux comptes autorisés à la voir.
    private VpnSession SessionFor(Guid profileId) => _sessions.GetOrAdd(profileId, key =>
    {
        VpnSession? session = null;
        session = new VpnSession(message =>
            Log(session?.ProfileName is { } name ? $"[{name}] {message}" : message, about: key));
        session.StateChanged += () =>
        {
            SessionChanged?.Invoke(key, session);
            BroadcastStatus();
        };
        return session;
    });

    private void BroadcastStatus()
    {
        foreach (var c in _clients.Values)
            SendStatus(c);
    }

    private void SendStatus(Client c) =>
        Send(c, new IpcEvent { Kind = IpcEventKind.Status, Status = Snapshot(c) });

    // Met le message dans la file de ce client, sans jamais attendre. File pleine : l'application ne lit plus, elle est fermée.
    private void Send(Client c, IpcEvent e)
    {
        if (!c.Outbox.Writer.TryWrite(e))
            DropClient(c);   // file pleine (client déjà fermé : sans effet)
    }

    // Seule tâche qui écrit vers ce client, dans l'ordre de la file. Écriture bloquée plus de WriteTimeout
    // (l'application ne lit plus) : client fermé, ce qui interrompt aussi l'écriture en cours.
    private async Task WriterLoopAsync(Client c)
    {
        var reader = c.Outbox.Reader;
        try
        {
            while (await reader.WaitToReadAsync(_cts.Token))
            {
                while (reader.TryRead(out var e))
                {
                    var write = IpcProtocol.WriteAsync(c.Connection.Stream, e, _cts.Token);   // tampons effacés par IpcProtocol
                    try
                    {
                        await write.WaitAsync(WriteTimeout, _cts.Token);
                    }
                    catch (Exception)
                    {
                        // Écriture abandonnée : son échec (flux fermé ci-dessous) est observé, sans exception orpheline
                        _ = write.ContinueWith(static t => _ = t.Exception, CancellationToken.None,
                            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                        throw;
                    }
                }
            }
        }
        catch (Exception) { /* client parti, trop lent, ou arrêt du service */ }
        finally
        {
            DropClient(c);
        }
    }

    // Compteurs en direct une fois connecté
    private async Task TickLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(1000, ct); } catch (OperationCanceledException) { break; }
            if (_sessions.Values.Any(s => s.State == VpnState.Connected) && !_clients.IsEmpty)
                BroadcastStatus();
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
                connection = await _listener.AcceptAsync(m => Log(m, caller: AdminsOnly), ct);   // refus : pour les administrateurs
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (Exception ex)
            {
                Log(Loc.T($"Canal local : {ex.Message}", $"Local channel: {ex.Message}"));
                try { await Task.Delay(2000, ct); } catch (OperationCanceledException) { break; }
                continue;
            }

            Client client;
            lock (_acceptLock)
            {
                if (!MayAccept(connection.IsAdmin, connection.CallerId, _clients.Values.Select(x => (x.IsAdmin, x.CallerId))))
                {
                    connection.Dispose();
                    continue;
                }
                client = new Client(Interlocked.Increment(ref _nextClientId), connection, OutboxCapacity);
                _clients[client.Id] = client;
            }
            _ = Task.Run(() => WriterLoopAsync(client));
            _ = Task.Run(() => ClientLoopAsync(client, ct));
        }
    }

    // Place pour une application de plus ? Un compte non administrateur : 2 au plus, et jamais les dernières
    // places (réservées aux administrateurs) ; un compte ne peut donc pas bloquer les autres.
    internal static bool MayAccept(bool isAdmin, string callerId, IEnumerable<(bool IsAdmin, string CallerId)> connected)
    {
        var all = connected.ToList();
        if (all.Count >= MaxClients) return false;
        if (isAdmin) return true;
        if (all.Count >= MaxClients - AdminReservedClients) return false;
        return all.Count(x => !x.IsAdmin && x.CallerId == callerId) < MaxClientsPerCaller;
    }

    private async Task ClientLoopAsync(Client c, CancellationToken ct)
    {
        try
        {
            // À l'ouverture : l'état actuel, le journal récent, et les connexions (Linux) — ce que ce compte peut voir
            LogLine[] logs;
            lock (_logLock) logs = _recentLogs.ToArray();
            SendStatus(c);
            foreach (var line in logs)
                if (CanSee(c, line))
                    Send(c, new IpcEvent { Kind = IpcEventKind.Log, Log = line.Text });
            if (_managesProfiles)
                SendProfiles(c);
            if (CurrentUpdateStatus() is { } update)
                Send(c, new IpcEvent { Kind = IpcEventKind.Update, Update = update });

            while (!ct.IsCancellationRequested)
            {
                var request = await IpcProtocol.ReadAsync<IpcRequest>(c.Connection.Stream, ct);
                if (request is null) break;
                Handle(c, request);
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
        {
            c.Outbox.Writer.TryComplete();   // la tâche d'écriture s'arrête ; les messages en attente sont abandonnés
            c.Connection.Dispose();          // interrompt aussi une écriture ou une lecture en cours
        }
    }

    // ---------------------------------------------------------------- commandes

    private void Handle(Client c, IpcRequest r)
    {
        if (r.Language is not null)
            Loc.Language = Loc.Parse(r.Language);   // langue choisie dans l'application

        switch (r.Command)
        {
            case IpcCommand.Status:
                r.Wipe();
                SendStatus(c);
                break;

            case IpcCommand.Connect:
                Connect(c, r);
                break;

            case IpcCommand.Disconnect when r.ProfileId is { } id:
                r.Wipe();
                Disconnect(c, id);
                break;

            case IpcCommand.DisconnectAll:
                r.Wipe();
                // Administrateur : toutes les connexions ; sinon celles que ce compte a lancées
                foreach (var (sid, s) in _sessions)
                    if (c.IsAdmin || (_startedBy.TryGetValue(sid, out var by) && by == c.CallerId))
                        _ = Stop(s, Loc.T("demandée par l'utilisateur", "requested by the user"));
                break;

            case IpcCommand.TestIke:
            {
                if (!MayRunTest(c)) { r.Wipe(); break; }
                var profile = ResolveProfile(c, r, out byte[]? psk, out byte[]? pwd);
                if (profile is null) break;
                string caller = c.CallerId;
                if (!RunTest(r, () => IkeTunnelTest.RunAsync(profile, m => Log(m, caller: caller), psk, pwd), caller))
                {
                    if (psk is not null) Array.Clear(psk);   // test refusé : secrets effacés tout de suite
                    if (pwd is not null) Array.Clear(pwd);
                }
                break;
            }

            case IpcCommand.TestTun:
                r.Wipe();
                if (MayRunTest(c))
                    RunTest(r, () => TunTest.RunAsync(m => Log(m)));
                break;

            case IpcCommand.ListProfiles when _managesProfiles:
                r.Wipe();
                SendProfiles(c);
                break;

            case IpcCommand.SaveProfile when _managesProfiles && r.Profile is not null:
                SaveProfile(c, r);
                break;

            case IpcCommand.ImportProfile when _managesProfiles && r.Profile is not null:
                ImportProfile(c, r);
                break;

            case IpcCommand.ExportProfile when _managesProfiles:
                ExportProfile(c, r);
                break;

            case IpcCommand.ImportBundle when _managesProfiles && r.BundleData is not null:
                ImportBundle(c, r);
                break;

            case IpcCommand.DeleteProfile when _managesProfiles && r.ProfileId is { } delId:
                r.Wipe();
                DeleteProfile(c, r.RequestId, delId);
                break;

            case IpcCommand.TrustServer when r.ProfileId is { } trustId:
                r.Wipe();
                TrustServer(c, trustId);
                break;

            case IpcCommand.InstallUpdate:
                r.Wipe();
                RequestUpdate(c);
                break;

            case IpcCommand.CancelUpdate:
                r.Wipe();
                CancelUpdate(c);
                break;

            default:
                r.Wipe();
                Log(Loc.T($"Commande invalide ignorée : {r.Command}", $"Invalid command ignored: {r.Command}"), caller: c.CallerId);
                break;
        }
    }

    // Profil et secrets à utiliser :
    //  - Windows : envoyés par l'application (coffre de l'utilisateur) ;
    //  - Linux : lus dans le coffre du service, d'après l'identifiant (l'application n'a pas les secrets),
    //    si ce compte a le droit d'utiliser la connexion.
    // Linux : ce que l'application envoie (identifiant, PSK, mot de passe) ne sert qu'à compléter ce qui MANQUE
    // au coffre, pour cette connexion seulement (connexion partagée qu'un utilisateur ne peut pas modifier) :
    // un secret enregistré n'est jamais remplacé, et rien n'est écrit dans le coffre.
    // Les secrets renvoyés appartiennent à l'appelant (effacés par la session ou le test).
    private VpnProfile? ResolveProfile(Client c, IpcRequest r, out byte[]? psk, out byte[]? password) =>
        ResolveProfile(c.IsAdmin, c.CallerId, r, out psk, out password);

    internal VpnProfile? ResolveProfile(bool isAdmin, string callerId, IpcRequest r, out byte[]? psk, out byte[]? password)
    {
        psk = null;
        password = null;
        if (!_managesProfiles)
        {
            psk = r.Psk;
            password = r.PasswordUtf16;
            r.Identity = null;              // le profil envoyé contient déjà l'identifiant
            if (r.Profile is null) r.Wipe();
            else r.Profile.Owner = null;   // jamais fourni par l'application
            return r.Profile;
        }

        // Saisis pour cette connexion seulement : repris de la requête (effacés à la fin s'ils ne servent pas)
        byte[]? givenPsk = r.Psk, givenPassword = r.PasswordUtf16;
        string? givenIdentity = r.Identity;
        r.Psk = null;
        r.PasswordUtf16 = null;
        r.Identity = null;
        r.Wipe();
        try
        {
            Guid? id = r.ProfileId ?? r.Profile?.Id;
            var profile = id is { } x ? LoadProfile(x) : null;   // copie relue du coffre : modifiée en mémoire seulement
            if (profile is null)
            {
                Log(Loc.T("Connexion inconnue du service : ignorée", "Connection unknown to the service: ignored"), caller: callerId);
                return null;
            }
            if (!CanUse(isAdmin, callerId, profile.Owner))
            {
                Log(Loc.T($"Connexion refusée : {Denied(null, profile.Owner, "connect")}", $"Connection refused: {Denied(null, profile.Owner, "connect")}"),
                    caller: callerId);
                return null;
            }

            string? problem;
            bool filled = false;
            try
            {
                psk = VaultPsk(profile.Id);
                password = VaultPassword(profile.Id);
                problem = FillMissingForThisConnection(profile, ref psk, ref password, ref givenPsk, ref givenPassword, givenIdentity, out filled)
                    ?? (psk is null ? Loc.T("PSK absente du coffre.", "PSK missing from the vault.")
                        : password is null ? Loc.T("mot de passe absent du coffre.", "password missing from the vault.")
                        : null);
            }
            catch (Exception ex) { problem = ex.Message; }

            if (problem is not null)
            {
                if (psk is not null) Array.Clear(psk);
                if (password is not null) Array.Clear(password);
                psk = password = null;
                Log(Loc.T($"Connexion « {profile.Name} » impossible : {problem}", $"Connection \"{profile.Name}\" not possible: {problem}"), about: profile.Id);
                return null;
            }
            if (filled)
                Log(Loc.T("Secrets saisis pour cette connexion seulement (non enregistrés)", "Secrets entered for this connection only (not saved)"),
                    about: profile.Id);
            return profile;
        }
        finally
        {
            if (givenPsk is not null) Array.Clear(givenPsk);           // non utilisés
            if (givenPassword is not null) Array.Clear(givenPassword);
        }
    }

    // Complète ce qui manque au coffre avec ce que l'utilisateur a saisi pour cette connexion :
    //  - identifiant : seulement si celui du profil est vide (même contrôle que VpnProfile.Validate, 128 caractères au plus) ;
    //  - PSK / mot de passe : seulement s'ils sont absents du coffre (un secret enregistré gagne toujours).
    // Un secret utilisé passe de given* à psk / password (given* = null) ; les autres restent à effacer par l'appelant.
    // Renvoie un problème à afficher, ou null. filled : au moins une saisie utilisée.
    internal static string? FillMissingForThisConnection(VpnProfile profile, ref byte[]? psk, ref byte[]? password,
        ref byte[]? givenPsk, ref byte[]? givenPassword, string? givenIdentity, out bool filled)
    {
        filled = false;
        if (givenIdentity is not null && string.IsNullOrWhiteSpace(profile.Identity))
        {
            string identity = givenIdentity.Trim();
            if (identity.Length > 128 || identity.Any(ch => ch > 127 || char.IsControl(ch)))
                return Loc.T("identifiant invalide (caractères ASCII simples, 128 au plus).", "invalid username (plain ASCII characters, 128 at most).");
            // Mot de passe enregistré sans identifiant : il appartient au compte de celui qui l'a saisi, pas à
            // l'identifiant que fournirait un autre utilisateur. On ne l'associe jamais à un identifiant saisi ici.
            if (identity.Length > 0 && password is not null)
                return Loc.T("un mot de passe est enregistré pour cette connexion mais pas d'identifiant : demande à un administrateur de la compléter (sudo fortivpn edit).",
                             "a password is stored for this connection but no username: ask an administrator to complete it (sudo fortivpn edit).");
            if (identity.Length > 0)
            {
                profile.Identity = identity;
                filled = true;
            }
        }
        // Mot de passe enregistré, PSK saisie : qui connaît la PSK peut se faire passer pour le FortiGate (faux serveur
        // sur le chemin) et recevrait l'échange du mot de passe enregistré, qui n'est pas le sien. Refus.
        // L'inverse (PSK enregistrée, mot de passe saisi) reste possible : c'est son propre mot de passe.
        if (psk is null && givenPsk is { Length: > 0 } && password is not null)
            return Loc.T("un mot de passe est enregistré pour cette connexion mais pas sa PSK : demande à un administrateur de la compléter (sudo fortivpn edit).",
                         "a password is stored for this connection but not its PSK: ask an administrator to complete it (sudo fortivpn edit).");
        if (psk is null && givenPsk is { Length: > 0 })
        {
            psk = givenPsk;
            givenPsk = null;
            filled = true;
        }
        if (password is null && givenPassword is { Length: > 0 })
        {
            password = givenPassword;
            givenPassword = null;
            filled = true;
        }
        return null;
    }

    private void Connect(Client c, IpcRequest r)
    {
        var profile = ResolveProfile(c, r, out byte[]? psk, out byte[]? pwd);
        if (profile is null) return;

        // Windows : une session appartient au compte qui l'a lancée (un autre compte ne peut pas la reprendre)
        if (!_managesProfiles)
        {
            if (_owners.TryGetValue(profile.Id, out var previous) && !CanUse(c.IsAdmin, c.CallerId, previous))
            {
                if (psk is not null) Array.Clear(psk);
                if (pwd is not null) Array.Clear(pwd);
                Log(Loc.T($"Connexion refusée : {Denied(null, previous, "connect")}", $"Connection refused: {Denied(null, previous, "connect")}"),
                    caller: c.CallerId);
                return;
            }
            if (!_sessions.TryGetValue(profile.Id, out var current) || current.State == VpnState.Disconnected)
                _owners[profile.Id] = c.CallerId;
        }

        var session = SessionFor(profile.Id);
        string? refusal =
            _updateApplying ? Loc.T("mise à jour du service en cours", "service update in progress")
            : _testRunning ? Loc.T("un test est en cours", "a test is running")
            : session.State != VpnState.Disconnected ? Loc.T("cette connexion est déjà active", "this connection is already active")
            : _sessions.Values.Count(s => s.State != VpnState.Disconnected) >= MaxSessions
                ? Loc.T($"{MaxSessions} connexions simultanées au plus", $"at most {MaxSessions} simultaneous connections")
            : ConnectGuard?.Invoke(profile.Id);
        if (refusal is not null)
        {
            if (psk is not null) Array.Clear(psk);
            if (pwd is not null) Array.Clear(pwd);
            Log(Loc.T($"Connexion « {profile.Name} » ignorée : {refusal}", $"Connection \"{profile.Name}\" ignored: {refusal}"), caller: c.CallerId);
            return;
        }
        _startedBy[profile.Id] = c.CallerId;
        // Les secrets passent à la session, qui les efface à la fin de la connexion
        _ = session.ConnectAsync(profile, psk, pwd);
    }

    private void Disconnect(Client c, Guid id)
    {
        if (!_sessions.TryGetValue(id, out var target)) return;
        if (!c.IsAdmin && !(_owners.TryGetValue(id, out var owner) && CanUse(false, c.CallerId, owner)))
        {
            Log(Loc.T("Déconnexion refusée : cette connexion appartient à un autre utilisateur de l'ordinateur.",
                      "Disconnection refused: this connection belongs to another user of this computer."), caller: c.CallerId);
            return;
        }
        _ = Stop(target, Loc.T("demandée par l'utilisateur", "requested by the user"));
    }

    // Connectée : déconnexion propre ; en cours de connexion : annulation
    private static Task Stop(VpnSession s, string reason) => s.State switch
    {
        VpnState.Connected => s.DisconnectAsync(reason),
        VpnState.Connecting => s.StopAsync(reason),
        _ => Task.CompletedTask
    };

    // ---------------------------------------------------------------- connexions du coffre du service (Linux)

    private void SendProfiles(Client c)
    {
        List<VpnProfile> profiles;
        try { profiles = ProfileStore.LoadAll(); }
        catch (Exception ex)
        {
            Log(Loc.T($"Coffre illisible : {ex.Message}", $"Vault unreadable: {ex.Message}"));
            profiles = new();
        }
        foreach (var p in profiles) Remember(p);
        // Ce compte ne voit que ses connexions et les connexions partagées (administrateur : toutes)
        profiles = profiles.Where(p => CanUse(c.IsAdmin, c.CallerId, p.Owner)).ToList();
        // Pour chaque connexion : la PSK et le mot de passe sont-ils déjà saisis ? (coffre root, l'appli ne les voit pas)
        var missingPsk = profiles.Where(p => !ProfileStore.HasPsk(p.Id)).Select(p => p.Id).ToList();
        var missingPassword = profiles.Where(p => !ProfileStore.HasPassword(p.Id)).Select(p => p.Id).ToList();
        var e = new IpcEvent
        {
            Kind = IpcEventKind.Profiles, Profiles = profiles,
            MissingPsk = missingPsk, MissingPassword = missingPassword,
            ReadOnlyProfiles = ReadOnlyFor(c.IsAdmin, c.CallerId, _managesProfiles, profiles)
        };
        int hidden = FitProfilesEvent(e, c.CallerId);
        if (hidden > 0)
            Log(Loc.T($"⚠ Trop de connexions pour la liste : {hidden} non affichée(s) (supprime celles qui ne servent plus)",
                      $"⚠ Too many connections for the list: {hidden} not shown (delete the ones no longer used)"), caller: c.CallerId);
        Send(c, e);
    }

    // Un message ne peut pas dépasser IpcProtocol.MaxMessageBytes (sinon l'application serait déconnectée à chaque envoi).
    // Liste trop grande : on retire d'abord les connexions des autres comptes, puis les partagées, en dernier celles
    // de ce compte ; l'ordre de la liste ne change pas. Un seul message (les anciennes applications le remplacent
    // à chaque réception). Renvoie le nombre de connexions retirées.
    internal static int FitProfilesEvent(IpcEvent e, string callerId)
    {
        if (e.Profiles is not { Count: > 0 } profiles) return 0;
        const int Margin = 1024;
        int limit = IpcProtocol.MaxMessageBytes - Margin;
        int size = IpcProtocol.MeasureBytes(e);
        if (size <= limit) return 0;

        // Ordre de retrait : autres comptes, puis partagées, puis celles de ce compte (les plus loin dans la liste d'abord)
        var removalOrder = profiles
            .Select((p, i) => (p, i))
            .OrderByDescending(x => x.p.Owner is null ? 1 : x.p.Owner == callerId ? 0 : 2)
            .ThenByDescending(x => x.i)
            .Select(x => x.p)
            .ToList();
        int removed = 0;
        while (size > limit && removed < removalOrder.Count)
        {
            // Retrait par paquets, d'après la taille moyenne d'une connexion, puis nouvelle mesure
            int average = Math.Max(1, size / Math.Max(1, profiles.Count));
            int batch = Math.Clamp((size - limit) / average + 1, 1, removalOrder.Count - removed);
            foreach (var p in removalOrder.Skip(removed).Take(batch))
            {
                profiles.Remove(p);
                e.MissingPsk?.Remove(p.Id);
                e.MissingPassword?.Remove(p.Id);
                e.ReadOnlyProfiles?.Remove(p.Id);
            }
            removed += batch;
            size = IpcProtocol.MeasureBytes(e);
        }
        return removed;
    }

    // Linux : nombre de connexions limité par compte non administrateur (adding : connexions à ajouter).
    // Renvoie le refus à afficher, ou null.
    private static string? ProfileQuotaProblem(Client c, int adding)
    {
        if (c.IsAdmin) return null;
        int owned = ProfileStore.LoadAll().Count(p => p.Owner == c.CallerId);
        return QuotaProblem(owned, adding);
    }

    internal static string? QuotaProblem(int owned, int adding) =>
        owned + adding > MaxProfilesPerOwner
            ? Loc.T($"{MaxProfilesPerOwner} connexions au plus par compte : supprime celles qui ne servent plus.",
                    $"at most {MaxProfilesPerOwner} connections per account: delete the ones no longer used.")
            : null;

    // Connexions que ce compte peut utiliser mais pas modifier (l'application le dit au lieu d'échouer à l'enregistrement)
    internal static List<Guid> ReadOnlyFor(bool isAdmin, string callerId, bool managesProfiles, IEnumerable<VpnProfile> profiles) =>
        profiles.Where(p => CanUse(isAdmin, callerId, p.Owner) && !CanManageShared(isAdmin, callerId, managesProfiles, p.Owner)).Select(p => p.Id).ToList();

    private void BroadcastProfiles()
    {
        foreach (var c in _clients.Values)
            SendProfiles(c);
    }

    private void SaveProfile(Client c, IpcRequest r)
    {
        var profile = r.Profile!;
        List<string>? errors = null;
        try
        {
            var existing = LoadProfile(profile.Id);
            if (existing is not null && !CanManageHere(c, existing.Owner))
                errors = new() { Denied(existing, existing.Owner, "edit") };
            else if (existing is null && ProfileQuotaProblem(c, 1) is { } quota)
                errors = new() { quota };
            else if (_sessions.TryGetValue(profile.Id, out var s) && s.State != VpnState.Disconnected)
                errors = new() { Loc.T("Déconnecte cette connexion avant de la modifier.", "Disconnect this connection before editing it.") };
            else
            {
                // Propriétaire : jamais celui envoyé par l'application. Existante : inchangé ; nouvelle : ce compte.
                profile.Owner = existing is not null ? existing.Owner : c.CallerId;
                // Serveur ou identifiant changé sans nouveaux secrets : ProfileStore efface la PSK / le mot de passe
                ProfileStore.Save(profile, r.Psk, r.PasswordUtf16);
                Remember(profile);
            }
        }
        catch (ProfileValidationException ex) { errors = ex.Errors.ToList(); }
        catch (Exception ex) { errors = new() { ex.Message }; }
        finally { r.Wipe(); }

        if (errors is null)
            Log(Loc.T($"Connexion « {profile.Name} » enregistrée", $"Connection \"{profile.Name}\" saved"), about: profile.Id);
        Send(c, new IpcEvent { Kind = IpcEventKind.Result, RequestId = r.RequestId, Ok = errors is null, Errors = errors });
        if (errors is null) BroadcastProfiles();
    }

    // Import : enregistre un profil sans secrets (PSK et mot de passe saisis ensuite dans l'application).
    // Toujours un nouvel identifiant (jamais d'écrasement d'une connexion existante), appartenant à ce compte.
    private void ImportProfile(Client c, IpcRequest r)
    {
        var profile = r.Profile!;
        r.Wipe();
        profile.Id = Guid.NewGuid();
        profile.Owner = c.CallerId;
        List<string>? errors = null;
        try
        {
            if (ProfileQuotaProblem(c, 1) is { } quota)
                errors = new() { quota };
            else
            {
                var problems = ProfileStore.SaveMetadataOnly(profile);
                if (problems.Count > 0) errors = problems;
                else Remember(profile);
            }
        }
        catch (Exception ex) { errors = new() { ex.Message }; }

        if (errors is null)
            Log(Loc.T($"Connexion « {profile.Name} » importée (PSK et mot de passe à saisir)", $"Connection \"{profile.Name}\" imported (PSK and password to enter)"),
                about: profile.Id);
        Send(c, new IpcEvent { Kind = IpcEventKind.Result, RequestId = r.RequestId, Ok = errors is null, Errors = errors });
        if (errors is null) BroadcastProfiles();
    }

    // Export (Linux) : le service lit la connexion et ses secrets dans son coffre root, construit le fichier
    // .fvpn chiffré avec le mot de passe fourni, et renvoie les octets à l'application (qui les écrit sur le disque).
    // Réservé au propriétaire de la connexion et aux administrateurs (le fichier contient les secrets).
    private void ExportProfile(Client c, IpcRequest r)
    {
        Guid? id = r.ProfileId ?? r.Profile?.Id;
        string passphrase = r.Passphrase ?? "";
        List<string>? errors = null;
        byte[]? blob = null;
        byte[]? psk = null, pwd = null;
        try
        {
            var profile = id is { } x ? LoadProfile(x) : null;
            if (profile is null)
                errors = new() { Loc.T("Connexion inconnue du service.", "Connection unknown to the service.") };
            else if (!CanManageHere(c, profile.Owner))
                errors = new() { Denied(profile, profile.Owner, "export") };
            else if (!ProfileStore.HasPsk(profile.Id) || !ProfileStore.HasPassword(profile.Id))
                errors = new() { Loc.T("Cette connexion n'a pas encore sa PSK et son mot de passe.", "This connection does not have its PSK and password yet.") };
            else
            {
                psk = ProfileStore.LoadPsk(profile.Id);
                pwd = ProfileStore.LoadPassword(profile.Id);
                var item = new ExchangeItem { Profile = profile, Psk = psk, PasswordUtf16 = pwd };
                blob = ProfileExchange.Export(new[] { item }, passphrase);
                Log(Loc.T($"Connexion « {profile.Name} » exportée (fichier chiffré)", $"Connection \"{profile.Name}\" exported (encrypted file)"), about: profile.Id);
            }
        }
        catch (Exception ex) { errors = new() { ex.Message }; }
        finally
        {
            if (psk is not null) Array.Clear(psk);
            if (pwd is not null) Array.Clear(pwd);
            r.Wipe();
        }
        Send(c, new IpcEvent { Kind = IpcEventKind.Result, RequestId = r.RequestId, Ok = errors is null, Errors = errors, Blob = blob });
    }

    // Import (Linux) d'un fichier .fvpn : le service le déchiffre avec le mot de passe fourni et enregistre
    // chaque connexion AVEC ses secrets dans son coffre root, au nom de ce compte. Une seule réponse.
    private void ImportBundle(Client c, IpcRequest r)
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
                    if (ProfileQuotaProblem(c, 1) is { } quota)
                    {
                        (errors ??= new()).Add(Loc.T($"{it.Profile.Name} : {quota}", $"{it.Profile.Name}: {quota}"));
                        break;
                    }
                    it.Profile.Owner = c.CallerId;
                    var e = ProfileStore.SaveWithSecrets(it.Profile, it.Psk, it.PasswordUtf16);
                    if (e.Count == 0) { imported++; Remember(it.Profile); }
                    else (errors ??= new()).AddRange(e.Select(x => Loc.T($"{it.Profile.Name} : {x}", $"{it.Profile.Name}: {x}")));
                }
            }
            finally { foreach (var it in items) it.Wipe(); }
            if (imported > 0)
                Log(Loc.T($"{imported} connexion(s) importée(s) avec leurs secrets", $"{imported} connection(s) imported with their secrets"), caller: c.CallerId);
        }
        catch (Exception ex) { errors = new() { ex.Message }; }
        finally { r.Wipe(); }

        Send(c, new IpcEvent { Kind = IpcEventKind.Result, RequestId = r.RequestId, Ok = errors is null && imported > 0, Errors = errors });
        if (imported > 0) BroadcastProfiles();
    }

    // L'utilisateur confirme que le FortiGate a légitimement changé (nouvelle adresse, remplacement).
    // Réservé au propriétaire de la connexion (Windows : compte qui a lancé la session) et aux administrateurs.
    private void TrustServer(Client c, Guid id)
    {
        string? owner;
        VpnProfile? profile = null;
        bool known;
        if (_managesProfiles)
        {
            profile = LoadProfile(id);
            known = profile is not null;
            owner = profile?.Owner;
        }
        else known = _owners.TryGetValue(id, out owner);

        if (!c.IsAdmin && (!known || !CanManageHere(c, owner)))
        {
            string why = known ? Denied(profile, owner, "trust") : Loc.T("connexion inconnue du service.", "connection unknown to the service.");
            Log(Loc.T($"⚠ Empreinte du FortiGate non oubliée : {why}", $"⚠ FortiGate fingerprint not forgotten: {why}"), caller: c.CallerId);
            return;
        }
        try
        {
            SessionFor(id).TrustNewServer(id);
            Log(Loc.T("🔒 Empreinte du FortiGate oubliée : la prochaine connexion réussie enregistrera le nouveau serveur",
                      "🔒 FortiGate fingerprint forgotten: the next successful connection will save the new server"), about: id);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log(Loc.T($"⚠ Empreinte du FortiGate impossible à oublier : {ex.Message}", $"⚠ Cannot forget the FortiGate fingerprint: {ex.Message}"), about: id);
        }
    }

    private void DeleteProfile(Client c, Guid? requestId, Guid id)
    {
        List<string>? errors = null;
        var existing = LoadProfile(id);
        if (existing is not null && !CanManageHere(c, existing.Owner))
            errors = new() { Denied(existing, existing.Owner, "remove") };
        else if (existing is null && !c.IsAdmin)
            errors = new() { Loc.T("Connexion inconnue du service.", "Connection unknown to the service.") };
        else if (_sessions.TryGetValue(id, out var s) && s.State != VpnState.Disconnected)
            errors = new() { Loc.T("Déconnecte cette connexion avant de la supprimer.", "Disconnect this connection before deleting it.") };
        else
        {
            try
            {
                ProfileStore.Delete(id);
                _sessions.TryRemove(id, out _);
                _startedBy.TryRemove(id, out _);
                try { Security.ServerPinStore.Machine.Forget(id); } catch (Exception) { }   // empreinte orpheline
            }
            catch (Exception ex) { errors = new() { ex.Message }; }
        }
        Send(c, new IpcEvent { Kind = IpcEventKind.Result, RequestId = requestId, Ok = errors is null, Errors = errors });
        if (errors is null)
        {
            BroadcastProfiles();
            BroadcastStatus();
        }
    }

    // ---------------------------------------------------------------- mise à jour par le service (Windows installé)

    // Comptes qui ont lancé les connexions actives (null : inconnu)
    private List<string?> ActiveSessionStarters() => _sessions
        .Where(kv => kv.Value.State != VpnState.Disconnected)
        .Select(kv => _startedBy.TryGetValue(kv.Key, out var by) ? by : null)
        .ToList();

    // Demande d'une application : le service relit lui-même la dernière publication (la requête ne contient rien).
    // Refus (non disponible, déjà en cours, trop tôt, connexions d'un autre compte) : envoyé à ce client seulement.
    private void RequestUpdate(Client c)
    {
        string? refusal = null;
        CancellationTokenSource? cts = null;
        lock (_updateLock)
        {
            if (Updater is null)
                refusal = Loc.T("la mise à jour par le service n'est pas disponible ici", "the update through the service is not available here");
            else
            {
                var decision = InstalledUpdate.Authorize(c.IsAdmin, c.CallerId, ActiveSessionStarters(), _updateRunning,
                    _lastUpdateRequestUtc, DateTime.UtcNow);
                if (decision != UpdateRequestDecision.Allowed)
                    refusal = InstalledUpdate.RefusalMessage(decision);
                else
                {
                    _updateRunning = true;
                    _lastUpdateRequestUtc = DateTime.UtcNow;
                    _updateRequester = c.CallerId;
                    _updateCancel = cts = new CancellationTokenSource();
                }
            }
        }

        if (refusal is not null)
        {
            Log(Loc.T($"Mise à jour refusée : {refusal}", $"Update refused: {refusal}"), caller: c.CallerId);
            Send(c, new IpcEvent { Kind = IpcEventKind.Update, Update = new IpcUpdateStatus { Stage = IpcUpdateStage.Failed, Error = refusal } });
            return;
        }

        Log(Loc.T($"Mise à jour demandée par le compte {c.CallerId} ({c.Connection.Who})", $"Update requested by account {c.CallerId} ({c.Connection.Who})"),
            caller: AdminsOnly);
        Log(Loc.T("Mise à jour du service demandée : recherche de la dernière version…", "Service update requested: looking for the latest version…"));
        _ = Task.Run(() => RunUpdateAsync(c, cts!));
    }

    private async Task RunUpdateAsync(Client requester, CancellationTokenSource cts)
    {
        try
        {
            await Updater!.RunAsync($"{requester.CallerId} ({requester.Connection.Who})", BeforeApplyAsync, PublishUpdate, cts.Token);
        }
        catch (OperationCanceledException)
        {
            Log(Loc.T("Mise à jour annulée", "Update cancelled"));
            PublishUpdate(new IpcUpdateStatus { Stage = IpcUpdateStage.Failed, Error = Loc.T("mise à jour annulée", "update cancelled") });
        }
        catch (Exception ex)
        {
            Log(Loc.T($"⚠ Mise à jour impossible : {ex.Message}", $"⚠ Update failed: {ex.Message}"));
            PublishUpdate(new IpcUpdateStatus { Stage = IpcUpdateStage.Failed, Error = ex.Message });
        }
        finally
        {
            lock (_updateLock)
            {
                _updateRunning = false;
                _updateApplying = false;
                _updateRequester = null;
                _updateCancel = null;
            }
            cts.Dispose();
        }

        // Point de non-retour : dernière vérification, annonce aux applications (elles se relanceront quand le service
        // reviendra), puis toutes les connexions sont coupées proprement (Delete IKE, routes et DNS rétablis)
        async Task BeforeApplyAsync(Version version)
        {
            lock (_updateLock)
            {
                if (!requester.IsAdmin && ActiveSessionStarters().Any(s => s != requester.CallerId))
                    throw new UpdateInstallException(InstalledUpdate.RefusalMessage(UpdateRequestDecision.OtherUsersConnected));
                _updateApplying = true;
            }
            Log(Loc.T($"Installation de la version {version.ToString(3)} : les connexions sont coupées et le service va redémarrer",
                      $"Installing version {version.ToString(3)}: connections are closed and the service will restart"));
            PublishUpdate(new IpcUpdateStatus { Stage = IpcUpdateStage.Applying, Version = version.ToString(3) });
            var stops = _sessions.Values.Select(s => Stop(s, Loc.T("mise à jour du service", "service update"))).ToArray();
            try { await Task.WhenAll(stops).WaitAsync(TimeSpan.FromSeconds(25)); }
            catch (TimeoutException) { }
            foreach (var s in _sessions.Values.Where(s => s.State != VpnState.Disconnected))
                try { await s.StopAsync(Loc.T("mise à jour du service", "service update")).WaitAsync(TimeSpan.FromSeconds(5)); }
                catch (Exception) { }
        }
    }

    // Annulation (avant le point de non-retour) : par le compte qui a demandé la mise à jour, ou un administrateur
    private void CancelUpdate(Client c)
    {
        lock (_updateLock)
        {
            if (_updateCancel is null || _updateApplying) return;
            if (!c.IsAdmin && c.CallerId != _updateRequester) return;
            try { _updateCancel.Cancel(); } catch (ObjectDisposedException) { }
        }
    }

    // Étape envoyée à toutes les applications (progression du téléchargement : 4 fois par seconde au plus)
    private void PublishUpdate(IpcUpdateStatus status)
    {
        var now = DateTime.UtcNow;
        bool isLastChunk = status.Total > 0 && status.Done >= status.Total;
        if (status.Stage == IpcUpdateStage.Downloading && _updateStatus?.Stage == IpcUpdateStage.Downloading
            && !isLastChunk && now - _lastProgressUtc < TimeSpan.FromMilliseconds(250))
            return;
        lock (_updateLock)
        {
            _lastProgressUtc = now;
            _updateStatus = status;
            BroadcastUpdate(status);   // sous le verrou : les étapes partent dans l'ordre (mise en file seulement, sans attente)
        }
    }

    private void BroadcastUpdate(IpcUpdateStatus status)
    {
        var e = new IpcEvent { Kind = IpcEventKind.Update, Update = status };
        foreach (var c in _clients.Values)
            Send(c, e);
    }

    // Résultat de la mise à jour précédente (lu au démarrage du service dans le fichier de l'assistant) :
    // envoyé aux applications connectées, et à celles qui se connectent dans les minutes qui suivent
    public void PublishUpdateResult(UpdateResult result)
    {
        if (result.Outcome == UpdateOutcome.Pending) return;
        bool ok = result.Outcome == UpdateOutcome.Succeeded;
        string v = result.Version.ToString(3);
        Log(ok ? Loc.T($"Mise à jour installée : version {v}", $"Update installed: version {v}")
               : Loc.T($"⚠ La mise à jour vers la version {v} a échoué : {result.Message}", $"⚠ The update to version {v} failed: {result.Message}"));
        var status = new IpcUpdateStatus
        {
            Stage = ok ? IpcUpdateStage.Done : IpcUpdateStage.Failed,
            Version = v,
            Error = ok ? null : (result.Message.Length > 0 ? result.Message : Loc.T("raison inconnue", "unknown reason"))
        };
        lock (_updateLock)
        {
            _restartResult = status;
            _restartResultUtc = DateTime.UtcNow;
        }
        PublishUpdate(status);
    }

    // Étape à envoyer à une application qui se connecte : mise à jour en cours, ou résultat de celle qui vient de
    // redémarrer le service (les applications relancées l'affichent)
    private IpcUpdateStatus? CurrentUpdateStatus()
    {
        lock (_updateLock)
        {
            if (_updateRunning) return _updateStatus;
            return _restartResult is not null && DateTime.UtcNow - _restartResultUtc < InstalledUpdate.ResultLifetime ? _restartResult : null;
        }
    }

    // ---------------------------------------------------------------- tests

    // caller : compte seul destinataire du journal du test (test IKE : profil et serveur de ce compte)
    private bool RunTest(IpcRequest r, Func<Task> test, string? caller = null)
    {
        if (AnyActive || _updateApplying || !_commandLock.Wait(0))
        {
            r.Wipe();
            Log(Loc.T("Test ignoré : une connexion ou un autre test est en cours", "Test ignored: a connection or another test is running"), caller: caller);
            return false;
        }
        _testRunning = true;
        BroadcastStatus();
        _ = Task.Run(async () =>
        {
            try { await test(); }
            catch (Exception ex) { Log(Loc.T($"Erreur du test : {ex.Message}", $"Test error: {ex.Message}"), caller: caller); }
            finally
            {
                r.Wipe();
                _testRunning = false;
                _commandLock.Release();
                BroadcastStatus();
            }
        });
        return true;
    }

    // Tests (interface TUN, échange IKE) : un par compte non administrateur toutes les 30 s
    private bool MayRunTest(Client c)
    {
        var now = DateTime.UtcNow;
        DateTime? last = _lastTestUtc.TryGetValue(c.CallerId, out var t) ? t : null;
        if (!TestAllowed(c.IsAdmin, last, now))
        {
            Log(Loc.T($"Test ignoré : un test toutes les {TestInterval.TotalSeconds:0} s au plus", $"Test ignored: one test every {TestInterval.TotalSeconds:0} s at most"),
                caller: c.CallerId);
            return false;
        }
        if (!c.IsAdmin) _lastTestUtc[c.CallerId] = now;
        return true;
    }

    internal static bool TestAllowed(bool isAdmin, DateTime? lastUtc, DateTime nowUtc) =>
        isAdmin || lastUtc is not { } last || nowUtc < last || nowUtc - last >= TestInterval;
}
