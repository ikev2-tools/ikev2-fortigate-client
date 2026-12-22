using System;
using System.Buffers.Binary;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using FortiVpnClient.Core.Esp;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Security;
using FortiVpnClient.Core.Tunnel;


namespace FortiVpnClient.Core.Session;

public enum VpnState { Disconnected, Connecting, Connected, Disconnecting }

// Session VPN persistante : IKE (PSK + EAP-MSCHAPv2), Child SA ESP, adaptateur WinTun,
// réponses aux DPD du FortiGate, keepalives NAT-T et fermeture propre.
// Aucun secret ni aucune clé n'est journalisé.
public sealed class VpnSession
{
    private const int NatKeepaliveSeconds = 20;    // garde ouverte la traduction NAT de la box
    private const int DpdIdleSeconds = 30;     // sans nouvelles du FortiGate depuis 30 s : on vérifie sa présence
    private const int DpdRetrySeconds = 10;    // délai de réponse attendu avant de réessayer
    private const int DpdMaxAttempts = 4;      // coupure après 4 essais sans réponse (environ 70 s de silence)
    private const byte NotifyNoAdditionalSas = 35;   // type sur 2 octets : 0x0023
    private const byte ExchangeCreateChildSa = 36;
    private const byte ProtocolIke = 1;
    private const byte ProtocolEsp = 3;

    private readonly Action<string> _log;
    private readonly object _stateLock = new();
    private volatile bool _abortRequested;   // annulation demandée pendant « Connecting »
    private TaskCompletionSource _idle = CompletedIdle();   // terminé quand la session revient à Disconnected

    private static TaskCompletionSource CompletedIdle()
    {
        var t = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        t.SetResult();
        return t;
    }

    private volatile IkeChannel? _channel;   // UDP 4500 ou TCP, selon le profil
    private IkeSaInitResponse? _saInit;
    private IkeKeyMaterial? _keys;
    private IkeLoginResult? _login;
    private ChildSaKeys? _child;
    private EspSession? _esp;
    private ITunDevice? _tun;
    private CancellationTokenSource? _cts;
    private Task? _receiveTask, _maintenanceTask;
    private Thread? _outboundThread;
    private long _lastRxTick;      // dernier paquet authentifié reçu du FortiGate (ESP ou IKE à l'ICV valide)
    private PeerMessageWindow _peerRequests = new();   // Message ID des requêtes IKE du FortiGate (anti-rejeu)
    private uint _nextMsgId;              // prochain Message ID de NOS requêtes IKE (DPD, Delete)
    private long _dpdPending = -1;        // Message ID de la vérification de présence en attente (-1 = aucune), accès atomique
    private int _dpdAttempts;
    private long _dpdSentTick;
    private int _dpdAnsweredByPeer;       // vérifications auxquelles le FortiGate a répondu
    private long _lastEspRxTick;   // dernier paquet ESP valide reçu (vrai trafic)
    private IReadOnlyList<Ipv4Subnet> _routes = Array.Empty<Ipv4Subnet>();   // réseaux autorisés dans le tunnel
    private InboundFilter? _inbound;   // paquets entrants autorisés (IP interne, routes, sources interdites)
    private long _filteredIn;      // paquets déchiffrés mais rejetés par le filtre d'adresses
    private int _badIkeMessages;   // messages IKE reçus pendant la session et rejetés (ICV, format)
    private bool _dnsApplied;      // DNS du FortiGate posé sur l'interface : à retirer à la déconnexion
    private ServerRoute? _serverRoute;   // tunnel complet : route /32 du FortiGate sur la carte physique, à retirer

    // DNS du FortiGate : seulement les serveurs joignables par le tunnel. Un échec n'empêche pas la connexion
    // (les adresses IP restent utilisables), il est signalé comme alerte.
    // Tunnel complet : sans DNS utilisable du FortiGate, les requêtes DNS partent vers le DNS habituel (souvent la
    // box, sur le réseau local donc HORS du tunnel) : c'est signalé comme alerte, pas comme simple information.
    private async Task ApplyDnsAsync(IReadOnlyList<Ipv4Subnet> routes, bool fullTunnel)
    {
        var offered = _login?.DnsServers ?? Array.Empty<IPAddress>();
        if (offered.Count == 0)
        {
            if (fullTunnel) WarnFullTunnelDns(Loc.T("le FortiGate ne fournit pas de serveur DNS", "the FortiGate provides no DNS server"));
            else _log(Loc.T("DNS : le FortiGate n'en fournit pas, DNS habituel conservé", "DNS: none provided by the FortiGate, usual DNS kept"));
            return;
        }
        var usable = DnsConfigurator.Reachable(offered, routes);
        if (usable.Count == 0)
        {
            if (fullTunnel) WarnFullTunnelDns(Loc.T($"les serveurs DNS du FortiGate ({string.Join(", ", offered)}) ne sont pas utilisables",
                                                    $"the FortiGate's DNS servers ({string.Join(", ", offered)}) are not usable"));
            else _log(Loc.T($"DNS : serveur(s) du FortiGate ({string.Join(", ", offered)}) hors du tunnel, DNS habituel conservé",
                            $"DNS: FortiGate server(s) ({string.Join(", ", offered)}) outside the tunnel, usual DNS kept"));
            return;
        }

        string? error = await DnsConfigurator.ApplyAsync(_deviceName!, usable, _login?.DnsDomain, fullTunnel);
        if (error is null)
        {
            _dnsApplied = true;
            _log(Loc.T($"DNS du VPN : {string.Join(", ", usable)}", $"VPN DNS: {string.Join(", ", usable)}") +
                 (_login?.DnsDomain is { } d ? Loc.T($", domaine {d}", $", domain {d}") : ""));
        }
        else
        {
            _dnsApplied = true;   // réglage partiel possible : on le défait quand même
            Warn(Loc.T("le DNS du VPN n'a pas pu être configuré : les noms internes ne seront peut-être pas trouvés", "the VPN DNS could not be configured: internal names may not resolve"),
                 Loc.T($"Utilise les adresses IP en attendant. Détail : {error}", $"Use IP addresses meanwhile. Detail: {error}"));
        }
    }

    private void WarnFullTunnelDns(string cause) =>
        Warn(Loc.T($"tunnel complet mais {cause} : le DNS habituel est conservé, tes requêtes DNS peuvent sortir hors du tunnel (box, réseau local)",
                   $"full tunnel but {cause}: the usual DNS is kept, your DNS queries may leave outside the tunnel (router, local network)"),
             Loc.T("Préviens l'administrateur du FortiGate (DNS du Config Mode). En attendant, les noms internes du site ne seront peut-être pas trouvés.",
                   "Tell the FortiGate administrator (Config Mode DNS). Meanwhile, the site's internal names may not resolve."));

    // Compteurs (lus par le statut)
    private long _packetsOut, _packetsIn, _bytesOut, _bytesIn, _tunDrops;
    private long _unicastOut;   // paquets sortants unicast : ceux qui attendent normalement une réponse
    private int _dpdAnswered;

    public VpnState State { get; private set; } = VpnState.Disconnected;
    public DateTime? ConnectedSince { get; private set; }
    public string? AssignedIp { get; private set; }
    public string? ProfileName { get; private set; }   // profil connecté (ou en cours de connexion)
    public Guid? ProfileId { get; private set; }
    public IPAddress? Server { get; private set; }    // FortiGate joint (connu une fois connecté)
    public IReadOnlyList<Ipv4Subnet> Routes => _routes;
    // Tunnel complet (pas de liste split tunnel) : tout le trafic IPv4 passe par le site
    public bool FullTunnel { get; private set; }
    public string? DeviceName => _deviceName;
    private string? _deviceName;   // interface de cette connexion (FortiVpnClient 2, fortivpn1...)
    private Guid? _claimedId;      // réseaux enregistrés dans TunnelRegistry, à libérer à la déconnexion
    public ConnectStage CurrentStage { get; private set; } = ConnectStage.Profile;

    // Trafic utile (octets IP, hors chiffrement) depuis le début de la connexion
    public long BytesSent => Interlocked.Read(ref _bytesOut);
    public long BytesReceived => Interlocked.Read(ref _bytesIn);
    public bool IsConnecting => State == VpnState.Connecting;

    // Dernier problème signalé (échec de connexion, coupure, alerte pendant la session). null = rien à signaler
    public Diagnosis? LastProblem { get; private set; }
    public bool LastProblemIsError { get; private set; }

    public event Action? StateChanged;

    public VpnSession(Action<string> log) => _log = log;

    private void ReportProblem(Diagnosis d, bool isError)
    {
        LastProblem = d;
        LastProblemIsError = isError;
        StateChanged?.Invoke();
    }

    private void ClearWarning()
    {
        if (LastProblem is not null && !LastProblemIsError)
        {
            LastProblem = null;
            StateChanged?.Invoke();
        }
    }

    public string Describe()
    {
        return State switch
        {
            VpnState.Connected =>
                Loc.T($"Connecté à « {ProfileName} » depuis {ConnectedSince:HH:mm:ss} ({DateTime.Now - ConnectedSince:hh\\:mm\\:ss}), IP {AssignedIp}", $"Connected to \"{ProfileName}\" since {ConnectedSince:HH:mm:ss} ({DateTime.Now - ConnectedSince:hh\\:mm\\:ss}), IP {AssignedIp}"),
            VpnState.Connecting => Loc.T($"Connexion à « {ProfileName} » : {ConnectionDiagnostics.Progress(CurrentStage)}...", $"Connecting to \"{ProfileName}\": {ConnectionDiagnostics.Progress(CurrentStage)}..."),
            VpnState.Disconnecting => Loc.T("Déconnexion...", "Disconnecting..."),
            _ => Loc.T("Déconnecté", "Disconnected")
        };
    }

    public string Stats()
    {
        var esp = _esp;
        string rejects = esp is null ? "" :
            Loc.T($" ; rejets ESP : SPI {esp.RejectedSpi}, ICV {esp.RejectedIcv}, rejeu {esp.RejectedReplay}, " +
                  $"format {esp.RejectedFormat}, padding {esp.RejectedPadding}",
                  $"; ESP rejects: SPI {esp.RejectedSpi}, ICV {esp.RejectedIcv}, replay {esp.RejectedReplay}, " +
                  $"format {esp.RejectedFormat}, padding {esp.RejectedPadding}");
        long packetsOut = Interlocked.Read(ref _packetsOut), bytesOut = Interlocked.Read(ref _bytesOut) / 1024;
        long packetsIn = Interlocked.Read(ref _packetsIn), bytesIn = Interlocked.Read(ref _bytesIn) / 1024;
        long tunDrops = Interlocked.Read(ref _tunDrops), filteredIn = Interlocked.Read(ref _filteredIn);
        return Loc.T(
            $"Paquets envoyés {packetsOut} ({bytesOut} Ko), " +
            $"reçus {packetsIn} ({bytesIn} Ko), " +
            $"DPD répondus {_dpdAnswered}, vérifications de présence réussies {_dpdAnsweredByPeer}, pertes interface {tunDrops}, " +
            $"filtrés (adresse non autorisée) {filteredIn}{rejects}",
            $"Packets sent {packetsOut} ({bytesOut} KB), " +
            $"received {packetsIn} ({bytesIn} KB), " +
            $"DPD answered {_dpdAnswered}, successful presence checks {_dpdAnsweredByPeer}, interface drops {tunDrops}, " +
            $"filtered (unauthorized address) {filteredIn}{rejects}");
    }

    // ---------------------------------------------------------------- connexion

    // psk / passwordUtf16 : secrets fournis par l'appelant (le service les reçoit de l'application, qui les lit
    // dans le coffre de l'utilisateur). null = les lire dans le coffre du compte courant.
    // Les tableaux fournis appartiennent ensuite à la session : ils sont effacés à la fin de la connexion.
    public async Task ConnectAsync(VpnProfile profile, byte[]? suppliedPsk = null, byte[]? suppliedPassword = null)
    {
        lock (_stateLock)
        {
            if (State != VpnState.Disconnected)
            {
                if (suppliedPsk is not null) CryptographicOperations.ZeroMemory(suppliedPsk);
                if (suppliedPassword is not null) CryptographicOperations.ZeroMemory(suppliedPassword);
                return;
            }
            State = VpnState.Connecting;
            ProfileName = profile.Name;
            ProfileId = profile.Id;
            LastProblem = null;
            ServerIdentityChanged = false;
            _abortRequested = false;
            _idle = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        ResetCounters();

        var stage = ConnectStage.Profile;
        void Step(ConnectStage s)
        {
            if (_abortRequested) throw new OperationCanceledException();
            stage = s;
            CurrentStage = s;
            _log($"… {ConnectionDiagnostics.Progress(s)}");
            StateChanged?.Invoke();
        }

        byte[]? psk = suppliedPsk, pwd = suppliedPassword;   // effacés dans le finally, même en cas d'échec précoce
        try
        {
            Step(ConnectStage.Profile);
            var problems = profile.Validate();
            if (problems.Count > 0)
                throw new DiagnosisException(stage, Loc.T("le profil est incomplet ou invalide", "the profile is incomplete or invalid"),
                    string.Join(" ", problems) + Loc.T(" Corrige-le avec « Modifier ».", " Fix it with \"Edit\"."));
            var subnets = profile.GetSubnets();
            // Secrets lus avant tout échange réseau : une absence est signalée tout de suite
            psk ??= ProfileStore.LoadPsk(profile.Id);
            pwd ??= ProfileStore.LoadPassword(profile.Id);

            Step(ConnectStage.Contact);
            _log(Loc.T($"Connexion à « {profile.Name} »", $"Connecting to \"{profile.Name}\""));
            var ikeSuite = profile.GetIkeSuite();
            var espSuite = profile.GetEspSuite();
            using var kex = new IkeKeyExchange(ikeSuite.Group);
            var start = await IkeConnector.StartAsync(profile.Server, profile.Transport, profile.TcpPort, kex, _log,
                ch =>
                {
                    _channel = ch;
                    if (_abortRequested) ch.Dispose();   // annulation pendant l'ouverture
                }, ikeSuite);
            var channel = start.Channel;
            _saInit = start.SaInit;
            byte[] nonceI = start.Nonce;
            ulong spiI = start.Spi;
            var parsed = IkeParser.ParseSaInitResponse(_saInit.Raw, ikeSuite);
            if (!channel.IsTcp && !_saInit.NatDetected)
                throw new DiagnosisException(stage, Loc.T("aucun NAT détecté entre toi et le FortiGate", "no NAT detected between you and the FortiGate"),
                    Loc.T("Ce client ne gère que l'ESP encapsulé en UDP 4500 (cas d'une box Internet) ou en TCP. Connexion directe non gérée.", "This client only supports ESP encapsulated in UDP 4500 (behind an Internet router) or TCP. Direct connections are not supported."));
            _log(Loc.T($"Canal : {channel.Description}", $"Channel: {channel.Description}"));
            _log(Loc.T($"Algorithmes : Phase 1 {ikeSuite}, Phase 2 {espSuite}", $"Algorithms: Phase 1 {ikeSuite}, Phase 2 {espSuite}"));

            byte[] shared = kex.ComputeSharedSecret(parsed.ResponderKePublic);
            _keys = IkeKeyDerivation.Derive(shared, nonceI, parsed.ResponderNonce, spiI, _saInit.ResponderSpi, ikeSuite);
            CryptographicOperations.ZeroMemory(shared);

            Step(ConnectStage.PskAuth);
            var auth = await IkeAuth.RunPskAsync(channel, _saInit, parsed, nonceI, _keys, psk, profile.Identity, esp: espSuite);
            if (!auth.AuthVerified)
                throw new IkeServerAuthenticationException(Loc.T("AUTH PSK du FortiGate invalide", "invalid FortiGate PSK AUTH"));
            if (!auth.EapRequired)
                throw new DiagnosisException(stage, Loc.T("le FortiGate ne demande pas d'identifiant ni de mot de passe (EAP)", "the FortiGate does not ask for a username and password (EAP)"),
                    Loc.T("Ce client attend une Phase 1 « PSK + EAP » (XAuth / EAP activé) : configuration du FortiGate inattendue.", "This client expects a \"PSK + EAP\" Phase 1 (EAP enabled): unexpected FortiGate configuration."));

            // Empreinte du FortiGate, vérifiée AVANT l'échange MSCHAPv2 (dérivé du mot de passe) : ServerPinGuard
            var observedPin = ServerPinGuard.Observe(profile.Server, channel.Peer, auth.ResponderId);
            var saInitNow = start.SaInit;
            IkeKeyMaterial keysNow = _keys;
            (_login, var pinCheck) = await ServerPinGuard.SendPasswordAsync(Pins, profile.Id, observedPin, stage, _log,
                () =>
                {
                    Step(ConnectStage.UserAuth);
                    return IkeLogin.RunAsync(channel, saInitNow, keysNow, auth.RawResponse,
                        nonceI, parsed.ResponderNonce, profile.Identity, pwd, subnets, childSpi: auth.ChildSpi, esp: espSuite);
                },
                onBlocked: () => ServerIdentityChanged = true);

            Step(ConnectStage.Tunnel);
            if (_login.AssignedIp is null && _login.ChildSaAccepted)
                throw new DiagnosisException(stage, Loc.T("le FortiGate n'a pas attribué d'adresse IP interne", "the FortiGate did not assign an internal IP address"),
                    Loc.T("Le Config Mode doit être activé sur la Phase 1 du FortiGate, avec une plage d'adresses.", "Config Mode must be enabled on the FortiGate's Phase 1, with an address pool."));
            if (!_login.ChildSaAccepted || _login.ChildSaBody is null || _login.AssignedIp is null)
                throw new DiagnosisException(stage, Loc.T($"tunnel refusé : {_login.Status}", $"tunnel refused: {_login.Status}"),
                    Loc.T("Réessaie. Si ça se répète, envoie le journal.", "Try again. If it happens again, send the log."));

            // Le FortiGate a prouvé qu'il connaît aussi le mot de passe : il peut devenir le serveur de référence
            if (pinCheck == PinCheck.NoPin) SaveServerPin(profile.Id, observedPin);
            else if (pinCheck == PinCheck.Match)
                _log(Loc.T("✔ Identité du FortiGate vérifiée : même serveur que d'habitude", "✔ FortiGate identity verified: same server as usual"));

            _child = IkeChildSa.Derive(_keys, nonceI, parsed.ResponderNonce, _login.ChildSaBody, _login.ChildSpi, espSuite);
            _esp = new EspSession(_child);
            AssignedIp = _login.AssignedIp;
            _log(Loc.T($"Authentifié. IP interne {AssignedIp}, réseaux accordés par le FortiGate : {_login.AcceptedTsR}, liste split tunnel : ",
                       $"Authenticated. Internal IP {AssignedIp}, networks granted by the FortiGate: {_login.AcceptedTsR}, split tunnel list: ") +
                 (_login.SplitSubnets is { Count: > 0 } ? string.Join(", ", _login.SplitSubnets) : Loc.T("aucune", "none")));

            // Routes : réseaux accordés, sinon liste split tunnel du FortiGate, sinon « Réseaux distants » du
            // profil, sinon tunnel complet (voir RoutePlanner). Vérification contre les autres VPN actifs et
            // enregistrement faits d'un bloc (deux connexions lancées ensemble)
            RoutePlan? plan;
            string? routeError;
            var localNetworks = RoutePlanner.LocalNetworks();
            var activeAddresses = RoutePlanner.ActiveAddresses();
            var localServices = RoutePlanner.LocalServicesNow();
            IPAddress.TryParse(AssignedIp, out var assignedIp);
            IReadOnlyList<TunnelClaim> others;
            lock (TunnelRegistry.SyncRoot)
            {
                others = TunnelRegistry.Others(profile.Id);
                // IP interne choisie par le FortiGate : jamais une adresse spéciale ni une adresse déjà prise sur ce PC
                string? ipError = RoutePlanner.CheckAssignedIp(assignedIp, _saInit.Address, activeAddresses, others, localNetworks);
                if (ipError is not null)
                    throw new DiagnosisException(stage, ipError,
                        Loc.T("Si un autre VPN est connecté, déconnecte-le puis réessaie. Sinon, préviens l'administrateur du FortiGate (plage d'adresses du Config Mode).",
                              "If another VPN is connected, disconnect it and try again. Otherwise, tell the FortiGate administrator (Config Mode address pool)."));
                plan = RoutePlanner.Plan(_login.AcceptedSubnets, _login.SplitSubnets, _saInit.Address, out routeError,
                    requested: subnets, localNetworks: localNetworks, otherTunnels: others, localServices: localServices);
                if (plan is not null)
                {
                    TunnelRegistry.Register(new TunnelClaim(profile.Id, profile.Name, _saInit.Address, plan.Routes, assignedIp));
                    _claimedId = profile.Id;
                }
            }
            if (plan is null)
                throw new DiagnosisException(stage, routeError!,
                    RoutePlanner.BlockedByOtherConnection(routeError!, others)
                        ? Loc.T("Déconnecte l'autre connexion, puis réessaie.", "Disconnect the other connection, then try again.")
                        : Loc.T("Vérifie « Réseaux distants » dans le profil (par exemple le réseau local du site), sinon préviens l'administrateur du FortiGate (liste split tunnel de la Phase 1).",
                                "Check \"Remote networks\" in the profile (for example the site's local network), otherwise tell the FortiGate administrator (Phase 1 split-tunnel list)."));
            var routes = plan.Routes;
            _routes = routes;
            FullTunnel = plan.FullTunnel;
            if (plan.FullTunnel)
                Warn(RoutePlanner.FullTunnelWarning, RoutePlanner.FullTunnelAdvice);
            Server = _saInit.Address;
            // Filtre entrant : réseaux locaux relevés maintenant (rejetés comme sources en tunnel complet)
            _inbound = new InboundFilter(assignedIp!, routes, localNetworks);
            foreach (var w in plan.Warnings)
                Warn(w, Loc.T("Si tu as besoin de tes appareils locaux pendant la connexion, utilise un autre réseau (partage de connexion) ou change la plage de ta box.", "If you need your local devices while connected, use another network (hotspot) or change your router's address range."));
            foreach (var w in plan.VpnConflicts)
                Warn(w, Loc.T("Pour joindre ce réseau par cette connexion, déconnecte d'abord l'autre.", "To reach this network through this connection, disconnect the other one first."));
            foreach (var w in plan.InfrastructureWarnings ?? [])
                Warn(w, Loc.T("Si Internet ou la résolution des noms ne marchent plus pendant la connexion, déconnecte-toi et préviens l'administrateur du FortiGate (réseaux accordés), ou utilise un autre réseau.",
                              "If the Internet or name resolution stops working while connected, disconnect and tell the FortiGate administrator (granted networks), or use another network."));

            Step(ConnectStage.Adapter);
            _tun = TunDevice.Open();
            _deviceName = _tun.Name;
            _log(Loc.T($"Interface réseau : {_deviceName}", $"Network interface: {_deviceName}"));
            if (plan.FullTunnel)
            {
                // Avant les routes du tunnel : le FortiGate doit rester joignable par la connexion Internet
                var (serverRoute, serverRouteError) = await NetworkConfigurator.AddServerRouteAsync(_saInit.Address);
                if (serverRouteError is not null)
                    throw new DiagnosisException(stage,
                        Loc.T("impossible de garder la route vers le FortiGate hors du tunnel complet", "cannot keep the route to the FortiGate outside the full tunnel"),
                        Loc.T($"Renseigne « Réseaux distants » dans le profil pour ne router que certains réseaux. Détail : {serverRouteError}",
                              $"Fill in \"Remote networks\" in the profile to route only some networks. Detail: {serverRouteError}"));
                _serverRoute = serverRoute;
                _log(serverRoute is null
                    ? Loc.T($"Route du FortiGate : {_saInit.Address} est sur le réseau local, rien à ajouter",
                            $"FortiGate route: {_saInit.Address} is on the local network, nothing to add")
                    : Loc.T($"Route du FortiGate : {_saInit.Address} reste joint par {serverRoute.Gateway} (hors tunnel)",
                            $"FortiGate route: {_saInit.Address} stays reached through {serverRoute.Gateway} (outside the tunnel)"));
            }
            string? netError = await NetworkConfigurator.ConfigureAsync(_deviceName, assignedIp!, routes);
            if (netError is not null)
                throw new DiagnosisException(stage,
                    Loc.T("le système refuse de configurer l'adresse ou les routes du tunnel", "the system refuses to configure the tunnel address or routes"),
                    (OperatingSystem.IsWindows()
                        ? Loc.T("Lance l'application en administrateur. Détail Windows : ", "Run the application as administrator. Windows detail: ")
                        : Loc.T("Lance la commande avec sudo. Détail : ", "Run the command with sudo. Detail: ")) + netError);

            await ApplyDnsAsync(routes, plan.FullTunnel);

            _cts = new CancellationTokenSource();
            var ct = _cts.Token;
            long now = Environment.TickCount64;
            Volatile.Write(ref _lastRxTick, now);
            Volatile.Write(ref _lastEspRxTick, now);
            _nextMsgId = _login.NextMsgId;
            _peerRequests = new PeerMessageWindow();
            Volatile.Write(ref _dpdPending, -1);
            _dpdAttempts = 0;
            _dpdAnsweredByPeer = 0;

            _receiveTask = Task.Run(() => ReceiveLoopAsync(ct));
            _maintenanceTask = Task.Run(() => MaintenanceLoopAsync(ct));
            _outboundThread = new Thread(() => OutboundLoop(ct)) { IsBackground = true, Name = "ESP sortant" };
            _outboundThread.Start();

            lock (_stateLock)
            {
                // Annulation ou coupure survenue pendant le démarrage : on démonte au lieu de se déclarer connecté
                if (_abortRequested) throw new OperationCanceledException();
                ConnectedSince = DateTime.Now;
                CurrentStage = ConnectStage.Session;
                State = VpnState.Connected;
            }
            _log(Loc.T($"✔ Connecté à « {profile.Name} » : routes {string.Join(", ", routes)} ({plan.Source})", $"✔ Connected to \"{profile.Name}\": routes {string.Join(", ", routes)} ({plan.Source})"));
            StateChanged?.Invoke();
        }
        catch (Exception ex) when (_abortRequested)
        {
            _log(Loc.T($"Connexion annulée ({ConnectionDiagnostics.Label(stage)}) : {ex.GetType().Name}", $"Connection cancelled ({ConnectionDiagnostics.Label(stage)}): {ex.GetType().Name}"));
            await TearDownAsync(sendDelete: _login is not null);
        }
        catch (Exception ex)
        {
            var d = ConnectionDiagnostics.Explain(stage, ex);
            _log(Loc.T($"✖ Échec à l'étape « {d.StageLabel} » : {d.Cause}.", $"✖ Failed at step \"{d.StageLabel}\": {d.Cause}."));
            _log(Loc.T($"   À faire : {d.Advice}", $"   To do: {d.Advice}"));
            ReportProblem(d, isError: true);
            await TearDownAsync(sendDelete: _login is not null);
        }
        finally
        {
            if (psk is not null) CryptographicOperations.ZeroMemory(psk);
            if (pwd is not null) CryptographicOperations.ZeroMemory(pwd);
        }
    }

    // ---------------------------------------------------------------- déconnexion

    public async Task DisconnectAsync(string reason, bool sendDelete = true)
    {
        lock (_stateLock)
        {
            if (State != VpnState.Connected)
                return;
            State = VpnState.Disconnecting;
        }
        StateChanged?.Invoke();
        _log(Loc.T($"Déconnexion : {reason}", $"Disconnecting: {reason}"));
        _log(Stats());
        await TearDownAsync(sendDelete);
    }

    // Arrêt dans tous les états (fermeture de l'application) : connecté → déconnexion propre ;
    // connexion en cours → annulation (la socket est fermée pour débloquer l'attente réseau) ;
    // puis attente du retour à Disconnected (adaptateur supprimé, clés effacées).
    public async Task StopAsync(string reason)
    {
        VpnState s;
        lock (_stateLock) s = State;

        if (s == VpnState.Connected)
        {
            await DisconnectAsync(reason);
        }
        else if (s == VpnState.Connecting)
        {
            _abortRequested = true;
            _log(Loc.T($"Annulation de la connexion : {reason}", $"Cancelling the connection: {reason}"));
            try { _channel?.Dispose(); } catch (Exception) { }
        }

        if (s != VpnState.Disconnected)
            await Task.WhenAny(_idle.Task, Task.Delay(TimeSpan.FromSeconds(20)));
    }

    private async Task TearDownAsync(bool sendDelete)
    {
        State = VpnState.Disconnecting;

        _cts?.Cancel();
        try
        {
            if (_receiveTask is not null) await _receiveTask;
            if (_maintenanceTask is not null) await _maintenanceTask;
        }
        catch (Exception) { /* boucles arrêtées */ }
        bool outboundStopped = _outboundThread is null || _outboundThread.Join(10_000);
        if (!outboundStopped)
            _log(Loc.T("Le thread ESP sortant ne s'arrête pas : adaptateur laissé ouvert jusqu'à la fermeture de l'application",
                       "The outbound ESP thread does not stop: adapter left open until the application closes"));

        if (sendDelete && _channel is not null && _login is not null && _saInit is not null && _keys is not null)
        {
            try
            {
                _log(Loc.T("Fermeture IKE : ", "IKE shutdown: ") + await IkeLogin.SendDeleteAsync(_channel, _login, _saInit, _keys, firstMsgId: _nextMsgId));
            }
            catch (Exception ex)
            {
                _log(Loc.T($"Fermeture IKE impossible : {ex.Message}", $"IKE shutdown failed: {ex.Message}"));
            }
        }

        if (_dnsApplied)
        {
            if (_deviceName is not null) await DnsConfigurator.RevertAsync(_deviceName);
            _dnsApplied = false;
        }
        if (outboundStopped)
            _tun?.Dispose();   // supprime l'adaptateur, son IP et sa route
        if (_serverRoute is { } serverRoute)
        {
            // Route /32 du FortiGate sur la carte physique (tunnel complet) : elle ne part pas avec l'adaptateur
            await NetworkConfigurator.RemoveServerRouteAsync(serverRoute);
            _serverRoute = null;
        }
        FullTunnel = false;
        _channel?.Dispose();
        _cts?.Dispose();
        if (_child is not null) IkeChildSa.Wipe(_child);
        if (_keys is not null) IkeKeyDerivation.Wipe(_keys);

        _tun = null; _channel = null; _cts = null; _child = null; _keys = null; _esp = null; _inbound = null;
        _login = null; _saInit = null; _receiveTask = null; _maintenanceTask = null; _outboundThread = null;
        ConnectedSince = null;
        if (LastProblem is not null && !LastProblemIsError) LastProblem = null;
        AssignedIp = null;
        ProfileName = null;
        Server = null;
        _deviceName = null;
        if (_claimedId is { } claimed)
        {
            TunnelRegistry.Unregister(claimed);
            _claimedId = null;
        }

        State = VpnState.Disconnected;
        _log(Loc.T("Déconnecté", "Disconnected"));
        StateChanged?.Invoke();
        _idle.TrySetResult();
    }

    // Coupure non demandée, déclenchée depuis une boucle interne (ne doit pas attendre la boucle elle-même)
    private void DisconnectInBackground(Diagnosis problem, bool sendDelete)
    {
        _log(Loc.T($"✖ Connexion coupée : {problem.Cause}.", $"✖ Connection lost: {problem.Cause}."));
        _log(Loc.T($"   À faire : {problem.Advice}", $"   To do: {problem.Advice}"));
        ReportProblem(problem, isError: true);
        _abortRequested = true;   // si la connexion n'est pas encore déclarée établie, ConnectAsync démontera
        _ = Task.Run(() => DisconnectAsync(problem.Cause, sendDelete));
    }

    // Interface du tunnel perdue pendant la session : le trafic ne passerait plus (ou plus par le tunnel)
    private void TunnelInterfaceLost(Exception ex)
    {
        _log(Loc.T($"Interface du tunnel en erreur : {ex.GetType().Name} : {ex.Message}",
                   $"Tunnel interface error: {ex.GetType().Name}: {ex.Message}"));
        DisconnectInBackground(new Diagnosis(ConnectStage.Session,
            Loc.T($"l'interface réseau du tunnel ({_deviceName}) a disparu ou ne répond plus : le trafic ne passe plus par le VPN",
                  $"the tunnel network interface ({_deviceName}) disappeared or stopped responding: traffic no longer goes through the VPN"),
            Loc.T("Reconnecte-toi. Si ça se répète, un autre logiciel (gestionnaire réseau, autre VPN, pare-feu) supprime peut-être l'interface du VPN.",
                  "Reconnect. If it happens again, another program (network manager, other VPN, firewall) may be removing the VPN interface.")),
            sendDelete: true);
    }

    private static string ReconnectAdvice =>
        Loc.T("Reconnecte-toi. Si ça se répète : session coupée par l'administrateur, ou clés expirées (au bout de 12 h environ par défaut).", "Reconnect. If it happens again: session closed by the administrator, or keys expired (after about 12 h by default).");

    // ---------------------------------------------------------------- boucles

    // Interface TUN -> ESP -> UDP 4500 / TCP (thread dédié, réveillé dès qu'un paquet sort)
    private void OutboundLoop(CancellationToken ct)
    {
        var tun = _tun!;
        var esp = _esp!;
        var channel = _channel!;

        while (!ct.IsCancellationRequested)
        {
            byte[]? ip;
            try { ip = tun.Receive(200); }
            catch (Exception ex)
            {
                // Interface du tunnel disparue ou en erreur (Linux : interface supprimée ; WinTun : session terminée).
                // Sans ce thread, plus rien ne part dans le tunnel alors que l'état resterait « Connecté » :
                // on coupe franchement, avec un diagnostic.
                if (!ct.IsCancellationRequested)
                    TunnelInterfaceLost(ex);
                break;
            }

            if (ip is null)
                continue;
            if (ip.Length < 20 || (ip[0] >> 4) != 4)
                continue;   // IPv6 et autres : non transportés

            try
            {
                // ESP brut, sans marqueur (RFC 3948 / RFC 9329)
                channel.SendEsp(esp.Encrypt(ip));
                Interlocked.Increment(ref _packetsOut);
                Interlocked.Add(ref _bytesOut, ip.Length);
                if (IsUnicast(ip)) Interlocked.Increment(ref _unicastOut);
            }
            catch (SocketException) { }
            catch (PacketTooLargeException) { Interlocked.Increment(ref _tunDrops); }   // ce paquet seulement
            catch (ObjectDisposedException) { break; }
            catch (System.IO.IOException) { if (ct.IsCancellationRequested) break; }   // TCP coupé : la réception le signale
            catch (InvalidOperationException ex)
            {
                // Numéro de séquence ESP épuisé : il faudrait renégocier
                DisconnectInBackground(new Diagnosis(ConnectStage.Session, ex.Message.TrimEnd('.'),
                    Loc.T("Reconnecte-toi.", "Reconnect.")), sendDelete: true);
                break;
            }
        }
    }

    // UDP 4500 / TCP -> keepalive / IKE / ESP
    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        var channel = _channel!;
        var esp = _esp!;
        var tun = _tun!;
        var inbound = _inbound!;

        while (!ct.IsCancellationRequested)
        {
            IkePacket p;
            try { p = await channel.ReceiveAsync(ct); }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (System.IO.IOException ex)
            {
                // TCP seulement : la connexion est tombée (le FortiGate ou le réseau l'a fermée)
                if (!ct.IsCancellationRequested)
                    DisconnectInBackground(new Diagnosis(ConnectStage.Session,
                        Loc.T($"connexion TCP perdue ({ex.Message.TrimEnd('.')})", $"TCP connection lost ({ex.Message.TrimEnd('.')})"),
                        Loc.T("Vérifie ta connexion Internet, puis reconnecte-toi.", "Check your Internet connection, then reconnect.")),
                        sendDelete: false);
                break;
            }

            // Signe de vie (_lastRxTick) seulement pour un paquet authentifié (ESP ou IKE à l'ICV valide) :
            // un keepalive ou un paquet usurpé ne doit pas masquer un FortiGate disparu
            if (p.Kind == IkePacketKind.Keepalive)
                continue;   // keepalive NAT-T (non authentifié)
            if (p.Kind == IkePacketKind.Ike)
            {
                await HandleIkeAsync(p.Data);
                continue;
            }

            byte[]? ip = esp.Decrypt(p.Data);
            if (ip is null)
                continue;
            Volatile.Write(ref _lastRxTick, Environment.TickCount64);
            if (!inbound.Allows(ip))
            {
                Interlocked.Increment(ref _filteredIn);
                continue;
            }
            Volatile.Write(ref _lastEspRxTick, Environment.TickCount64);

            try
            {
                tun.Send(ip);
                Interlocked.Increment(ref _packetsIn);
                Interlocked.Add(ref _bytesIn, ip.Length);
            }
            catch (InvalidOperationException)
            {
                Interlocked.Increment(ref _tunDrops);   // anneau plein, paquet refusé : ce paquet seulement
            }
            catch (TunDeviceLostException ex)
            {
                if (!ct.IsCancellationRequested)
                    TunnelInterfaceLost(ex);
                break;
            }
        }
    }

    // Keepalives NAT-T, détection d'un FortiGate muet, et alertes pendant la session :
    //  - le tunnel envoie mais ne reçoit plus rien (site injoignable, réseau qui filtre) ;
    //  - des paquets reçus sont rejetés en masse (clés ou session désynchronisées) ;
    //  - plus aucune nouvelle du FortiGate (avant la coupure automatique).
    private async Task MaintenanceLoopAsync(CancellationToken ct)
    {
        var channel = _channel!;
        var esp = _esp!;
        long lastKeepalive = Environment.TickCount64;

        long lastOut = 0;
        long lastSendGrowthTick = 0;    // dernier moment où l'on a envoyé du trafic
        int lastRejects = 0;
        bool oneWayWarned = false, rejectWarned = false, silenceWarned = false;

        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(5000, ct); }
            catch (OperationCanceledException) { break; }

            long now = Environment.TickCount64;
            if (now - lastKeepalive >= NatKeepaliveSeconds * 1000)
            {
                try { await channel.SendKeepaliveAsync(); } catch (Exception) { }
                lastKeepalive = now;
            }

            // Vérification de présence (DPD, RFC 7296 §2.4). Un FortiGate silencieux n'est PAS forcément
            // injoignable (certains n'envoient pas de keepalive) : on lui pose la question, chiffrée, et on ne
            // coupe que s'il ne répond pas à plusieurs essais.
            long silence = (now - Volatile.Read(ref _lastRxTick)) / 1000;
            long pending = Volatile.Read(ref _dpdPending);
            if (pending < 0)
            {
                if (silence >= DpdIdleSeconds)
                {
                    uint id = _nextMsgId++;
                    _dpdAttempts = 1;
                    _dpdSentTick = now;
                    Volatile.Write(ref _dpdPending, id);
                    await SendDpdAsync(id);
                }
            }
            else if (now - _dpdSentTick >= DpdRetrySeconds * 1000)
            {
                if (_dpdAttempts >= DpdMaxAttempts)
                {
                    DisconnectInBackground(new Diagnosis(ConnectStage.Session,
                        Loc.T($"le FortiGate ne répond plus aux vérifications de présence ({DpdMaxAttempts} essais) : connexion perdue", $"the FortiGate no longer answers presence checks ({DpdMaxAttempts} attempts): connection lost"),
                        Loc.T("Vérifie ta connexion Internet, puis reconnecte-toi. Si ça arrive souvent, le réseau où tu es bloque peut-être le VPN (UDP 4500).", "Check your Internet connection, then reconnect. If it happens often, the network you are on may block the VPN (UDP 4500).")),
                        sendDelete: false);
                    break;
                }
                _dpdAttempts++;
                _dpdSentTick = now;
                await SendDpdAsync((uint)pending);   // retransmission, même numéro de message
                if (_dpdAttempts == 2 && !silenceWarned)
                {
                    silenceWarned = true;
                    Warn(Loc.T("le FortiGate ne répond pas à la vérification de présence", "the FortiGate does not answer the presence check"),
                        Loc.T($"Nouvel essai en cours ; la connexion sera coupée après {DpdMaxAttempts} essais sans réponse. Vérifie ta connexion Internet.", $"Retrying; the connection will be closed after {DpdMaxAttempts} attempts without an answer. Check your Internet connection."));
                }
            }
            if (silenceWarned && Volatile.Read(ref _dpdPending) < 0 && silence < DpdIdleSeconds)
            {
                silenceWarned = false;
                Recovered(Loc.T("le FortiGate répond de nouveau", "the FortiGate answers again"));
            }

            // Trafic à sens unique : on envoie, rien de valide ne revient depuis 30 s
            long outNow = Interlocked.Read(ref _unicastOut);
            if (outNow > lastOut) lastSendGrowthTick = now;
            lastOut = outNow;
            long espSilence = (now - Volatile.Read(ref _lastEspRxTick)) / 1000;
            bool sendingRecently = lastSendGrowthTick != 0 && now - lastSendGrowthTick < 10_000;
            if (sendingRecently && espSilence >= 30 && !oneWayWarned)
            {
                oneWayWarned = true;
                Warn(Loc.T($"le tunnel envoie mais ne reçoit plus aucune réponse depuis {espSilence} s", $"the tunnel sends but has received no reply for {espSilence} s"),
                    Loc.T("La machine visée est peut-être éteinte ou injoignable sur le site. Si plus rien ne répond, déconnecte-toi et reconnecte-toi.", "The target machine may be off or unreachable on the site. If nothing answers anymore, disconnect and reconnect."));
            }
            else if (espSilence < 5 && oneWayWarned)
            {
                oneWayWarned = false;
                Recovered(Loc.T("le trafic circule de nouveau dans les deux sens", "traffic flows both ways again"));
            }

            // Signes d'attaque : paquets falsifiés, rejoués, messages IKE usurpés
            var attack = _attacks.Evaluate(esp.RejectedIcv, esp.RejectedReplay, Volatile.Read(ref _badIkeMessages), now);
            if (attack is not null) SecurityAlert(attack);

            // Rejets ESP de désynchronisation (SPI, format) en hausse rapide
            int rejects = esp.RejectedSpi + esp.RejectedFormat + esp.RejectedPadding;
            if (rejects - lastRejects >= 10 && !rejectWarned)
            {
                rejectWarned = true;
                Warn(Loc.T($"{rejects - lastRejects} paquets reçus rejetés en 5 s (SPI {esp.RejectedSpi}, format {esp.RejectedFormat + esp.RejectedPadding})", $"{rejects - lastRejects} received packets rejected in 5 s (SPI {esp.RejectedSpi}, format {esp.RejectedFormat + esp.RejectedPadding})"),
                    Loc.T("La session est peut-être désynchronisée avec le FortiGate : déconnecte-toi et reconnecte-toi.", "The session may be out of sync with the FortiGate: disconnect and reconnect."));
            }
            lastRejects = rejects;
        }
    }

    // Destination IPv4 ni broadcast (x.x.x.255) ni multicast (224-239) : un paquet qui attend une réponse
    private static bool IsUnicast(byte[] ip) => ip[19] != 255 && (ip[16] < 224 || ip[16] > 239);

    // Requête INFORMATIONAL vide (RFC 7296 §2.4) : le FortiGate doit y répondre s'il est toujours là
    private async Task SendDpdAsync(uint msgId)
    {
        var saInit = _saInit; var keys = _keys; var channel = _channel;
        if (saInit is null || keys is null || channel is null) return;
        ulong spiI = BinaryPrimitives.ReadUInt64BigEndian(saInit.RequestRaw.AsSpan(0));
        byte[] message = IkeLogin.BuildSkMessage(spiI, saInit.ResponderSpi, keys, IkeConstants.ExchangeInformational,
            IkeConstants.FlagInitiator, msgId, PayloadType.None, Array.Empty<byte>());
        try { await channel.SendIkeAsync(message); } catch (Exception) { }
    }

    private void Warn(string cause, string advice)
    {
        _log($"⚠ {cause}.");
        _log(Loc.T($"   À faire : {advice}", $"   To do: {advice}"));
        ReportProblem(new Diagnosis(ConnectStage.Session, cause, advice), isError: false);
    }

    // ---------------------------------------------------------------- sécurité

    // Empreintes des FortiGate connus (remplaçable pour les tests)
    public ServerPinStore Pins { get; init; } = ServerPinStore.Machine;

    // La dernière connexion a été bloquée parce que le FortiGate n'est plus celui d'habitude
    public bool ServerIdentityChanged { get; private set; }

    // « Faire confiance au nouveau serveur » : oublie l'empreinte ; la prochaine connexion réussie enregistrera
    // le serveur joint. Renvoie false si aucune empreinte n'était connue.
    public bool TrustNewServer(Guid profileId)
    {
        bool forgotten = Pins.Forget(profileId);
        if (ServerIdentityChanged)
        {
            ServerIdentityChanged = false;
            LastProblem = null;
            StateChanged?.Invoke();
        }
        return forgotten;
    }

    // Nombre d'alertes d'attaque depuis le début de la connexion (l'interface notifie à chaque hausse)
    public int SecurityAlerts => _attacks.AlertCount;

    private AttackDetector _attacks = new();

    private void SaveServerPin(Guid profileId, ServerPin observed)
    {
        try
        {
            Pins.Save(profileId, observed);
            _log(Loc.T("🔒 Empreinte du FortiGate enregistrée : elle sera vérifiée à chaque connexion",
                       "🔒 FortiGate fingerprint saved: it will be checked on every connection"));
        }
        catch (Exception ex) when (ex is System.IO.IOException or UnauthorizedAccessException)
        {
            // Problème visible (pas seulement journalisé) : sans empreinte, un faux FortiGate ne sera pas repéré
            Warn(Loc.T("l'empreinte du FortiGate n'a pas pu être enregistrée : un changement de serveur ne sera pas détecté aux prochaines connexions",
                       "the FortiGate fingerprint could not be saved: a server change will not be detected on the next connections"),
                 Loc.T($"La connexion fonctionne. Si ça se répète, préviens l'administrateur de ce PC (droits sur le dossier des empreintes). Détail : {ex.Message}",
                       $"The connection works. If it happens again, tell this PC's administrator (permissions on the fingerprint folder). Detail: {ex.Message}"));
        }
    }

    private void SecurityAlert(AttackDetector.Alert a)
    {
        string cause = Loc.T(
            $"tentative d'interception ou de falsification détectée : {a.Tampered} paquet(s) falsifié(s), {a.Replayed} rejoué(s), {a.ForgedIke} message(s) de contrôle usurpé(s) en quelques secondes",
            $"interception or tampering attempt detected: {a.Tampered} tampered packet(s), {a.Replayed} replayed, {a.ForgedIke} forged control message(s) within seconds");
        string advice = Loc.T(
            "Tous ces paquets ont été rejetés : le chiffrement tient et rien n'a été accepté. Quelqu'un sur le réseau où tu es s'en prend peut-être au VPN : " +
            "évite ce réseau (Wi-Fi public, hôtel) et préviens l'administrateur si ça se répète.",
            "All these packets were rejected: encryption holds and nothing was accepted. Someone on your current network may be targeting the VPN: " +
            "avoid this network (public or hotel Wi-Fi) and tell the administrator if it happens again.");
        _log($"🛡 {cause}.");
        _log(Loc.T($"   À faire : {advice}", $"   To do: {advice}"));
        ReportProblem(new Diagnosis(ConnectStage.Session, cause, advice), isError: true);
    }

    private void Recovered(string message)
    {
        _log($"✔ {message}");
        ClearWarning();
    }

    // ---------------------------------------------------------------- IKE pendant la session

    private async Task HandleIkeAsync(byte[] msg)
    {
        var saInit = _saInit;
        var keys = _keys;
        var channel = _channel;
        if (saInit is null || keys is null || channel is null || msg.Length < IkeHeader.Size)
            return;

        ulong spiI = BinaryPrimitives.ReadUInt64BigEndian(msg.AsSpan(0));
        ulong spiR = BinaryPrimitives.ReadUInt64BigEndian(msg.AsSpan(8));
        ulong ourSpiI = BinaryPrimitives.ReadUInt64BigEndian(saInit.RequestRaw.AsSpan(0));
        if (spiI != ourSpiI || spiR != saInit.ResponderSpi)
            return;   // autre IKE SA (ancienne session)

        byte exchange = msg[18];
        byte flags = msg[19];
        uint msgId = BinaryPrimitives.ReadUInt32BigEndian(msg.AsSpan(20));

        if ((flags & IkeConstants.FlagResponse) != 0)
        {
            // Réponse à notre vérification de présence : acceptée seulement si l'ICV est valide
            if (exchange == IkeConstants.ExchangeInformational && Volatile.Read(ref _dpdPending) == msgId)
            {
                try { IkeLogin.DecryptInner(msg, keys); }
                catch (Exception) { return; }
                Interlocked.CompareExchange(ref _dpdPending, -1, msgId);
                Interlocked.Increment(ref _dpdAnsweredByPeer);
                Volatile.Write(ref _lastRxTick, Environment.TickCount64);
            }
            return;
        }

        System.Collections.Generic.List<(byte Type, byte[] Body)> inner;
        try { inner = IkeLogin.DecryptInner(msg, keys); }
        catch (Exception ex)
        {
            // Paquet invalide (ICV faux, usurpé...) : ignoré. Journal limité pour ne pas pouvoir être inondé
            CountBadIke(ex.Message);
            return;
        }
        // Message ID (RFC 7296 §2.3) : requête attendue -> traitée ; requête précédente -> même réponse renvoyée
        // sans la retraiter ; autre numéro (rejeu d'un ancien message) -> ignorée et comptée
        var verdict = _peerRequests.Classify(msgId);
        // Signe de vie seulement pour une requête NOUVELLE (ICV valide et numéro attendu) : un ancien message
        // authentique rejoué (Retransmit / Drop) ne doit pas faire croire que le FortiGate est toujours là.
        // Les réponses à nos propres vérifications de présence (DPD) sont comptées plus haut.
        if (PeerMessageWindow.ProvesLiveness(verdict))
            Volatile.Write(ref _lastRxTick, Environment.TickCount64);
        switch (verdict)
        {
            case PeerMessageWindow.Verdict.Retransmit:
                if (_peerRequests.LastReply is { } cached)
                {
                    try { await channel.SendIkeAsync(cached); }
                    catch (Exception ex) { _log(Loc.T($"Réponse IKE impossible : {ex.Message}", $"IKE response failed: {ex.Message}")); }
                }
                return;
            case PeerMessageWindow.Verdict.Drop:
                CountBadIke(Loc.T($"numéro de message {msgId} inattendu (attendu {_peerRequests.Expected})",
                                  $"unexpected message ID {msgId} (expected {_peerRequests.Expected})"));
                return;
        }

        byte replyFirst = PayloadType.None;
        byte[] replyInner = Array.Empty<byte>();
        Diagnosis? disconnectReason = null;

        if (exchange == IkeConstants.ExchangeInformational)
        {
            var deletes = inner.Where(p => p.Type == PayloadType.Delete && p.Body.Length >= 4).ToList();
            if (deletes.Any(p => p.Body[0] == ProtocolIke))
            {
                disconnectReason = new Diagnosis(ConnectStage.Session, Loc.T("le FortiGate a fermé la session", "the FortiGate closed the session"), ReconnectAdvice);
            }
            else if (deletes.Any(p => p.Body[0] == ProtocolEsp))
            {
                // Réponse : Delete de notre côté de la Child SA (notre SPI entrant)
                byte[] body = new byte[8];
                body[0] = ProtocolEsp; body[1] = 4; body[3] = 1;
                BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(4), _login?.ChildSpi ?? 0);
                replyFirst = PayloadType.Delete;
                replyInner = IkePayloads.Chain((PayloadType.Delete, body));
                disconnectReason = new Diagnosis(ConnectStage.Session, Loc.T("le FortiGate a fermé le tunnel", "the FortiGate closed the tunnel"), ReconnectAdvice);
            }
            else
            {
                Interlocked.Increment(ref _dpdAnswered);   // DPD : réponse vide
            }
        }
        else if (exchange == ExchangeCreateChildSa)
        {
            _log(Loc.T("Le FortiGate demande une renégociation (CREATE_CHILD_SA) : non gérée, refusée",
                       "The FortiGate requests a renegotiation (CREATE_CHILD_SA): not supported, refused"));
            replyFirst = PayloadType.Notify;
            replyInner = IkePayloads.Chain((PayloadType.Notify, new byte[] { 0, 0, 0, NotifyNoAdditionalSas }));
        }
        else
        {
            _peerRequests.Completed(null);   // échange non géré : sans réponse, mais le numéro est consommé
            return;
        }

        byte[]? reply = null;
        try
        {
            reply = IkeLogin.BuildSkMessage(ourSpiI, saInit.ResponderSpi, keys, exchange,
                IkeConstants.FlagInitiator | IkeConstants.FlagResponse, msgId, replyFirst, replyInner);
            _peerRequests.Completed(reply);   // gardée pour une éventuelle retransmission de la même requête
            await channel.SendIkeAsync(reply);
        }
        catch (Exception ex)
        {
            if (reply is null) _peerRequests.Completed(null);
            _log(Loc.T($"Réponse IKE impossible : {ex.Message}", $"IKE response failed: {ex.Message}"));
        }

        if (disconnectReason is not null)
            DisconnectInBackground(disconnectReason, sendDelete: false);
    }

    // Message IKE rejeté (ICV faux, format, rejeu) : compté pour la détection d'attaque, journal limité
    private void CountBadIke(string reason)
    {
        int n = Interlocked.Increment(ref _badIkeMessages);
        if (n <= 3 || n % 100 == 0)
            _log(Loc.T($"Message IKE invalide ignoré ({n} au total) : {reason}", $"Invalid IKE message ignored ({n} in total): {reason}"));
    }

    // ---------------------------------------------------------------- utilitaires

    private void ResetCounters()
    {
        Interlocked.Exchange(ref _packetsOut, 0);
        Interlocked.Exchange(ref _packetsIn, 0);
        Interlocked.Exchange(ref _bytesOut, 0);
        Interlocked.Exchange(ref _bytesIn, 0);
        Interlocked.Exchange(ref _tunDrops, 0);
        Interlocked.Exchange(ref _unicastOut, 0);
        Interlocked.Exchange(ref _filteredIn, 0);
        _badIkeMessages = 0;
        _dpdAnswered = 0;
        _attacks = new AttackDetector();
    }

}
