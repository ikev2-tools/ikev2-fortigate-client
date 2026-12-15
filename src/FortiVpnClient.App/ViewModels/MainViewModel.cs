using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Threading;
using FortiVpnClient.App.Localization;
using FortiVpnClient.Core.Ipc;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.App.ViewModels;

// Problème affiché dans le bandeau (venant du service, ou local : service injoignable)
public sealed record ProblemInfo(string StageLabel, string Cause, string Advice);

// L'application ne fait pas elle-même le VPN : elle pilote le service Windows (compte Système) par un
// pipe local. Elle lit les profils et les secrets dans le coffre de l'utilisateur et les transmet au
// service au moment de la connexion. Plusieurs connexions peuvent être actives en même temps :
// la carte d'état montre celle qui est sélectionnée dans la liste.
public class MainViewModel : INotifyPropertyChanged, IDisposable
{
    private const int MaxLogLines = 500;

    private readonly VpnServiceClient _client = new();
    private readonly DispatcherTimer _timer;
    private Dictionary<Guid, IpcSessionStatus> _sessions = new();
    private Dictionary<Guid, string> _previousStates = new();
    private Dictionary<Guid, int> _previousAlerts = new();   // alertes de sécurité au statut précédent (notification si elles augmentent)
    private bool _testRunning;
    private VpnProfile? _selectedProfile;

    // Notification à afficher près de l'horloge : titre, texte, erreur ?
    public event Action<string, string, bool>? Notify;

    // Version installée : étapes de la mise à jour faite par le service (fil de l'interface)
    public event Action<IpcUpdateStatus>? ServiceUpdateReceived;

    public MainViewModel()
    {
        _client.UpdateReceived += u => OnUi(() => ServiceUpdateReceived?.Invoke(u));
        _client.StatusReceived += s => OnUi(() => ApplyStatus(s));
        _client.LogReceived += line => OnUi(() => AppendLog(line));
        _client.ServiceAvailabilityChanged += available => OnUi(() =>
        {
            AddLog(Tr.T(available ? "ServiceJoined" : "ServiceLost"));
            if (!available)
            {
                _sessions = new();
                _testRunning = false;
                UpdateEntries();
            }
            RaiseAll();
        });
        _client.Start();

        // Rafraîchit la durée de connexion affichée
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => OnPropertyChanged(nameof(ConnectedSince));
        _timer.Start();
    }

    private static void OnUi(Action a) => Application.Current?.Dispatcher.BeginInvoke(a);

    // ---------------------------------------------------------------- état

    public ObservableCollection<FortiVpnClient.Core.Diagnostics.LogEntry> Log { get; } = new();
    public ObservableCollection<ProfileEntry> Profiles { get; } = new();

    public VpnProfile? SelectedProfile
    {
        get => _selectedProfile;
        set { _selectedProfile = value; OnPropertyChanged(); OnPropertyChanged(nameof(HasSelection)); RaiseAll(); }
    }

    public bool HasSelection => _selectedProfile is not null;
    public bool ServiceAvailable => _client.IsServiceAvailable;

    // Session de la connexion sélectionnée (null : jamais lancée, ou terminée sans problème)
    private IpcSessionStatus? Selected =>
        _selectedProfile is not null && _sessions.TryGetValue(_selectedProfile.Id, out var s) ? s : null;

    public IpcSessionStatus? SessionFor(Guid id) => _sessions.GetValueOrDefault(id);

    // --- connexion sélectionnée (carte d'état)
    public string Status => !ServiceAvailable ? Tr.T("ServiceDown") : Selected?.Description ?? Tr.T("Disconnected");
    public bool IsConnected => ServiceAvailable && Selected?.State == "Connected";
    public bool IsFullTunnel => IsConnected && Selected?.FullTunnel == true;   // pas de split tunnel
    public bool IsConnecting => ServiceAvailable && Selected?.State is "Connecting" or "Disconnecting";
    public bool CanConnectSelected => ServiceAvailable && !_testRunning && HasSelection && !IsConnected && !IsConnecting;
    public long BytesSent => Selected?.BytesSent ?? 0;
    public long BytesReceived => Selected?.BytesReceived ?? 0;
    public DateTime? ConnectedSince => Selected?.ConnectedSince;
    public string? AssignedIp => Selected?.AssignedIp;
    public string? Device => Selected?.Device;

    // --- toutes les connexions (icône, tests, fermeture)
    public IReadOnlyList<IpcSessionStatus> ActiveSessions =>
        _sessions.Values.Where(s => s.State != "Disconnected").ToList();
    public IReadOnlyList<IpcSessionStatus> ConnectedSessions =>
        _sessions.Values.Where(s => s.State == "Connected").ToList();
    public bool AnyActive => ServiceAvailable && ActiveSessions.Count > 0;
    public bool AnyConnected => ServiceAvailable && ConnectedSessions.Count > 0;
    public bool IsTestRunning => ServiceAvailable && _testRunning;
    // Les tests créent leur propre interface et parlent au FortiGate : seulement sans aucune connexion active
    public bool CanTest => ServiceAvailable && !_testRunning && !AnyActive;

    public string NameOf(IpcSessionStatus s) =>
        Profiles.FirstOrDefault(p => p.Id == s.ProfileId)?.Name ?? s.ProfileName ?? "?";

    public ProblemInfo? Problem =>
        !ServiceAvailable
            ? new ProblemInfo(Tr.T("ServiceStage"), _client.LastConnectionError ?? Tr.T("ServiceProblemCause"), Tr.T("ServiceProblemAdvice"))
            : Selected?.ProblemCause is null ? null
            : new ProblemInfo(Selected.ProblemStage ?? "", Selected.ProblemCause, Selected.ProblemAdvice ?? "");

    public bool ProblemIsError => !ServiceAvailable || Selected?.ProblemIsError == true;

    // Connexion sélectionnée bloquée : ce n'est pas le FortiGate habituel (bouton « Faire confiance au nouveau serveur »)
    public bool ServerChanged => ServiceAvailable && Selected?.ServerChanged == true;

    private void ApplyStatus(IpcStatus s)
    {
        var before = _previousStates;
        var alertsBefore = _previousAlerts;
        _sessions = s.Sessions.ToDictionary(x => x.ProfileId);
        _previousStates = s.Sessions.ToDictionary(x => x.ProfileId, x => x.State);
        _previousAlerts = s.Sessions.ToDictionary(x => x.ProfileId, x => x.SecurityAlerts);
        _testRunning = s.TestRunning;
        UpdateEntries();
        RaiseAll();

        // Notifications aux changements d'état, connexion par connexion
        foreach (var x in s.Sessions)
        {
            string was = before.GetValueOrDefault(x.ProfileId, "Disconnected");
            string name = NameOf(x);
            if (was != "Connected" && x.State == "Connected")
                Notify?.Invoke(Tr.T("NotifyConnected"), Tr.F("NotifyConnectedText", name), false);
            else if (was == "Connected" && x.State != "Connected" && x.ProblemIsError && x.ProblemCause is not null)
                Notify?.Invoke(Tr.T("NotifyLost"), $"{name} : {x.ProblemCause}", true);
            else if (was == "Connecting" && x.State == "Disconnected" && x.ProblemIsError && x.ProblemCause is not null)
                Notify?.Invoke(Tr.T("NotifyFailed"), $"{name} : {x.ProblemCause}", true);

            // Alerte d'attaque apparue depuis le statut précédent
            if (x.SecurityAlerts > alertsBefore.GetValueOrDefault(x.ProfileId) && x.ProblemCause is not null)
                Notify?.Invoke(Tr.T("NotifySecurity"), $"{name} : {x.ProblemCause}", true);
        }
    }

    // Pastilles de la liste
    private void UpdateEntries()
    {
        foreach (var e in Profiles)
        {
            var s = _sessions.GetValueOrDefault(e.Id);
            e.State = s?.State ?? "Disconnected";
            e.ServerChanged = s?.ServerChanged == true;
            e.SecurityAlerts = s?.SecurityAlerts ?? 0;
            e.NeedsSecrets = MissingParts(e.Profile).Any;
        }
    }

    private void RaiseAll()
    {
        foreach (var n in new[] { nameof(Status), nameof(IsConnected), nameof(IsConnecting), nameof(IsTestRunning),
                     nameof(CanConnectSelected), nameof(CanTest), nameof(AnyActive), nameof(AnyConnected),
                     nameof(Problem), nameof(ConnectedSince), nameof(ServiceAvailable), nameof(ServerChanged) })
            OnPropertyChanged(n);
    }

    // ---------------------------------------------------------------- journal

    private void AppendLog(string line)
    {
        Log.Insert(0, FortiVpnClient.Core.Diagnostics.LogEntry.Parse(line));
        while (Log.Count > MaxLogLines) Log.RemoveAt(Log.Count - 1);
    }

    public void AddLog(string message) =>
        OnUi(() => AppendLog($"{DateTime.Now:HH:mm:ss}  {message}"));

    public void LogStatus()
    {
        if (!ServiceAvailable)
        {
            AddLog(Tr.F("StatusLine", Tr.T("ServiceDown")));
            return;
        }
        var active = ActiveSessions;
        if (active.Count == 0)
        {
            AddLog(Tr.F("StatusLine", Tr.T("Disconnected")));
            return;
        }
        foreach (var s in active)
        {
            AddLog(Tr.F("StatusLine", s.Description));
            if (s.State == "Connected")
                AddLog("   " + Tr.F("TrafficLine", s.BytesSent / 1024, s.BytesReceived / 1024, s.AssignedIp));
        }
    }

    // ---------------------------------------------------------------- profils (coffre de l'utilisateur)

    public void ReloadProfiles(Guid? select = null)
    {
        Guid? keep = select ?? _selectedProfile?.Id;
        try
        {
            var all = ProfileStore.LoadAll();
            Profiles.Clear();
            foreach (var p in all) Profiles.Add(new ProfileEntry(p));
            UpdateEntries();
        }
        catch (Exception ex)
        {
            AddLog(Tr.F("ProfilesUnreadable", ex.Message));
        }
        SelectedProfile = (Profiles.FirstOrDefault(p => p.Id == keep) ?? Profiles.FirstOrDefault())?.Profile;
    }

    // Ce qui manque à une connexion pour se connecter (coffre de l'utilisateur, lisible ici directement)
    public MissingSecrets MissingParts(VpnProfile p) => new(
        Identity: string.IsNullOrWhiteSpace(p.Identity),
        Psk: !ProfileStore.HasPsk(p.Id),
        Password: !ProfileStore.HasPassword(p.Id));

    // Enregistre les secrets manquants saisis par l'utilisateur. Renvoie null si OK, sinon les erreurs.
    public IReadOnlyList<string>? CompleteSecrets(VpnProfile profile, string? identity, byte[]? psk, byte[]? password)
    {
        if (identity is not null) profile.Identity = identity;
        try
        {
            ProfileStore.Save(profile, psk, password);
            ReloadProfiles(profile.Id);
            return null;
        }
        catch (ProfileValidationException ex) { return ex.Errors; }
        catch (Exception ex) { return new[] { Tr.F("SaveFailed", ex.Message) }; }
        finally
        {
            if (psk is not null) Array.Clear(psk);
            if (password is not null) Array.Clear(password);
        }
    }

    // Export d'une connexion au format .fvpn (chiffré) : lit ses secrets dans le coffre et renvoie les octets
    // du fichier. Renvoie null et remplit « error » si un secret manque ou en cas d'échec.
    public byte[]? BuildExport(VpnProfile profile, string passphrase, out string? error)
    {
        error = null;
        var missing = MissingParts(profile);
        if (missing.Any)
        {
            error = Tr.T("ExportNoSecrets");
            return null;
        }
        byte[]? psk = null, password = null;
        try
        {
            psk = ProfileStore.LoadPsk(profile.Id);
            password = ProfileStore.LoadPassword(profile.Id);
            var item = new ExchangeItem { Profile = profile, Psk = psk, PasswordUtf16 = password };
            return ProfileExchange.Export(new[] { item }, passphrase);
        }
        catch (Exception ex)
        {
            error = Tr.F("ExportFailed", ex.Message);
            return null;
        }
        finally
        {
            if (psk is not null) Array.Clear(psk);
            if (password is not null) Array.Clear(password);
        }
    }

    // Import d'un fichier .fvpn déjà déchiffré : enregistre chaque connexion AVEC ses secrets.
    // Renvoie (importées, erreurs). Les items sont effacés (Wipe) ici.
    public (int Imported, List<string> Errors) ImportBundle(IReadOnlyList<ExchangeItem> items)
    {
        int ok = 0;
        var errors = new List<string>();
        try
        {
            foreach (var it in items)
            {
                var e = ProfileStore.SaveWithSecrets(it.Profile, it.Psk, it.PasswordUtf16);
                if (e.Count == 0) ok++; else errors.AddRange(e.Select(x => Loc.T($"{it.Profile.Name} : {x}", $"{it.Profile.Name}: {x}")));
            }
        }
        finally
        {
            foreach (var it in items) it.Wipe();
        }
        ReloadProfiles();
        return (ok, errors);
    }

    // Import FortiClient : enregistre chaque connexion sans secrets. Renvoie (importées, erreurs).
    public (int Imported, List<string> Errors) Import(IEnumerable<VpnProfile> profiles)
    {
        int ok = 0;
        var errors = new List<string>();
        foreach (var p in profiles)
        {
            var e = ProfileStore.SaveMetadataOnly(p);
            if (e.Count == 0) ok++; else errors.AddRange(e.Select(x => Loc.T($"{p.Name} : {x}", $"{p.Name}: {x}")));
        }
        ReloadProfiles();
        return (ok, errors);
    }

    public void DeleteSelectedProfile()
    {
        var p = _selectedProfile;
        if (p is null) return;
        try
        {
            ProfileStore.Delete(p.Id);
            AddLog(Tr.F("ProfileDeleted", p.Name));
        }
        catch (Exception ex)
        {
            AddLog(Tr.F("DeleteFailed", ex.Message));
        }
        ReloadProfiles();
    }

    // ---------------------------------------------------------------- commandes vers le service

    public void SelectProfile(Guid id) =>
        SelectedProfile = Profiles.FirstOrDefault(p => p.Id == id)?.Profile ?? SelectedProfile;

    // Connexion du profil donné (ou sélectionné), même si d'autres connexions sont actives
    public Task ConnectAsync(Guid? id = null) => SendWithSecretsAsync(IpcCommand.Connect, id);
    public Task TestIkeAsync() => SendWithSecretsAsync(IpcCommand.TestIke, null);

    public async Task TestTunAsync()
    {
        if (!CanTest)
        {
            AddLog(Tr.T(ServiceAvailable ? "TestNeedsIdle" : "ServiceDown"));
            return;
        }
        if (!await _client.SendAsync(new IpcRequest { Command = IpcCommand.TestTun }))
            AddLog(Tr.T("ServiceUnreachableCmd"));
    }

    // Redemande l'état au service (par exemple après un changement de langue)
    public Task RefreshStatusAsync() => _client.SendAsync(new IpcRequest { Command = IpcCommand.Status });

    // Déconnexion du profil donné (ou sélectionné)
    public async Task DisconnectAsync(Guid? id = null)
    {
        Guid? target = id ?? _selectedProfile?.Id;
        if (target is null) return;
        if (!await _client.SendAsync(new IpcRequest { Command = IpcCommand.Disconnect, ProfileId = target }))
            AddLog(Tr.T("ServiceUnreachableCmd"));
    }

    // L'utilisateur confirme que le FortiGate a légitimement changé : le service oublie l'empreinte enregistrée
    // (la prochaine connexion réussie enregistrera le serveur joint). Même chemin que Disconnect : pipe vers le
    // service, ou vers le moteur intégré en mode portable.
    public async Task TrustServerAsync(Guid? id = null)
    {
        Guid? target = id ?? _selectedProfile?.Id;
        if (target is null) return;
        if (!await _client.SendAsync(new IpcRequest { Command = IpcCommand.TrustServer, ProfileId = target }))
            AddLog(Tr.T("ServiceUnreachableCmd"));
    }

    // Version installée : demande au service d'installer la dernière version (il la cherche et la vérifie lui-même)
    public Task<bool> RequestServiceUpdateAsync() => _client.SendAsync(new IpcRequest { Command = IpcCommand.InstallUpdate });

    public Task<bool> CancelServiceUpdateAsync() => _client.SendAsync(new IpcRequest { Command = IpcCommand.CancelUpdate });

    public async Task DisconnectAllAsync()
    {
        if (!await _client.SendAsync(new IpcRequest { Command = IpcCommand.DisconnectAll }))
            AddLog(Tr.T("ServiceUnreachableCmd"));
    }

    // Lit les secrets dans le coffre de l'utilisateur et les transmet au service (effacés après envoi)
    private async Task SendWithSecretsAsync(IpcCommand command, Guid? id)
    {
        var profile = id is { } x ? Profiles.FirstOrDefault(p => p.Id == x)?.Profile : _selectedProfile;
        if (profile is null)
        {
            AddLog(Tr.T("PickProfile"));
            return;
        }
        if (!ServiceAvailable)
        {
            AddLog(Tr.T("ServiceDown"));
            return;
        }
        if (command == IpcCommand.TestIke ? !CanTest : _testRunning || SessionFor(profile.Id)?.State is "Connected" or "Connecting" or "Disconnecting")
        {
            AddLog(Tr.T(command == IpcCommand.TestIke ? "TestNeedsIdle" : "Busy"));
            return;
        }

        var request = new IpcRequest { Command = command, Profile = profile };
        try
        {
            request.Psk = ProfileStore.LoadPsk(profile.Id);
            request.PasswordUtf16 = ProfileStore.LoadPassword(profile.Id);
        }
        catch (Exception ex)
        {
            request.Wipe();
            AddLog(Tr.F("SecretsUnreadable", ex.Message));
            return;
        }

        if (!await _client.SendAsync(request))   // efface les secrets dans tous les cas
            AddLog(Tr.T("ServiceUnreachableCmd"));
    }

    // Quitter l'application : déconnexion de tout puis attente du retour à « Déconnecté » (au plus 20 s)
    public async Task DisconnectAndWaitAsync()
    {
        if (!AnyActive) return;
        await DisconnectAllAsync();
        for (int i = 0; i < 40 && ServiceAvailable && ActiveSessions.Count > 0; i++)
            await Task.Delay(500);
    }

    public void Dispose() => _client.Dispose();

    public event PropertyChangedEventHandler? PropertyChanged;

    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
