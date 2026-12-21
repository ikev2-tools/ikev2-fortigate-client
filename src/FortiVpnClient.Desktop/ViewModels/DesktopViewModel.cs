using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using Avalonia.Threading;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.ViewModels;
using FortiVpnClient.Core.Ipc;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Desktop.ViewModels;

public sealed record ProblemInfo(string StageLabel, string Cause, string Advice);

// Linux : ce qui manque à une connexion partagée, saisi pour une connexion seulement (jamais enregistré).
// null = rien à compléter. Psk en UTF-8, Password en UTF-16LE ; effacés après l'envoi.
public sealed record OneTimeSecrets(string? Identity, byte[]? Psk, byte[]? Password)
{
    public void Wipe()
    {
        if (Psk is not null) Array.Clear(Psk);
        if (Password is not null) Array.Clear(Password);
    }
}

// Pilote le service VPN (sans droits admin). Plusieurs connexions peuvent être actives en même temps ;
// la carte d'état montre celle qui est sélectionnée.
// Où sont les connexions :
//  - Linux : dans le coffre root du service fortivpnd. L'application reçoit la liste (sans secrets) et
//    envoie les modifications ; elle ne lit jamais les secrets enregistrés.
//  - Windows : dans le coffre de l'utilisateur ; les secrets sont lus ici et envoyés au service à la connexion.
public sealed class DesktopViewModel : INotifyPropertyChanged, IDisposable
{
    private const int MaxLogLines = 500;

    private readonly VpnServiceClient _client = new();
    private readonly DispatcherTimer _timer;
    private readonly Dictionary<Guid, TaskCompletionSource<IReadOnlyList<string>?>> _pending = new();
    private readonly Dictionary<Guid, TaskCompletionSource<IpcEvent>> _pendingEvents = new();   // ExportProfile : réponse complète (avec le fichier chiffré)
    private Dictionary<Guid, IpcSessionStatus> _sessions = new();
    private Dictionary<Guid, string> _previousStates = new();
    private Dictionary<Guid, int> _previousAlerts = new();   // alertes de sécurité au statut précédent (notification si elles augmentent)
    private bool _testRunning;
    private VpnProfile? _selectedProfile;

    public static bool ServerSideProfiles => OperatingSystem.IsLinux();

    // Notification système : titre, texte, erreur ?
    public event Action<string, string, bool>? Notify;

    private readonly bool _preview;   // aperçu de développement : données factices, aucun service
    private HashSet<Guid> _missingPsk = new();        // connexions dont la PSK n'est pas saisie (Linux : d'après le service)
    private HashSet<Guid> _missingPassword = new();   // idem pour le mot de passe
    private HashSet<Guid> _readOnly = new();          // Linux : connexions partagées que ce compte ne peut pas modifier

    public DesktopViewModel(bool preview = false)
    {
        _client.StatusReceived += s => OnUi(() => ApplyStatus(s));
        _client.LogReceived += line => OnUi(() => AppendLog(line));
        _client.ProfilesReceived += e => OnUi(() =>
        {
            _missingPsk = new HashSet<Guid>(e.MissingPsk ?? new());
            _missingPassword = new HashSet<Guid>(e.MissingPassword ?? new());
            _readOnly = new HashSet<Guid>(e.ReadOnlyProfiles ?? new());
            SetProfiles(e.Profiles ?? new());
        });
        _client.ResultReceived += e => OnUi(() =>
        {
            if (e.RequestId is not { } id) return;
            if (_pendingEvents.Remove(id, out var etcs)) { etcs.TrySetResult(e); return; }
            if (_pending.Remove(id, out var tcs))
                tcs.TrySetResult(e.Ok ? null : (IReadOnlyList<string>?)(e.Errors ?? new List<string> { "?" }));
        });
        _client.ServiceAvailabilityChanged += available => OnUi(() =>
        {
            AddLog(Tr.T(available ? "ServiceJoined" : "ServiceLost"));
            if (!available)
            {
                _sessions = new();
                _testRunning = false;
                UpdateEntries();
                foreach (var p in _pending.Values) p.TrySetResult(new[] { Tr.T("ServiceDown") });
                _pending.Clear();
                foreach (var p in _pendingEvents.Values) p.TrySetCanceled();
                _pendingEvents.Clear();
            }
            RaiseAll();
        });
        _preview = preview;
        if (!preview) _client.Start();

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => OnPropertyChanged(nameof(ConnectedSince));
        _timer.Start();
    }

    private static void OnUi(Action a) => Dispatcher.UIThread.Post(a);

    // ---------------------------------------------------------------- état

    public ObservableCollection<FortiVpnClient.Core.Diagnostics.LogEntry> Log { get; } = new();
    public ObservableCollection<ProfileEntry> Profiles { get; } = new();

    public VpnProfile? SelectedProfile
    {
        get => _selectedProfile;
        set { _selectedProfile = value; OnPropertyChanged(); RaiseAll(); }
    }

    public bool HasSelection => _selectedProfile is not null;
    public bool ServiceAvailable => _preview || _client.IsServiceAvailable;
    public string? ServiceError => _client.LastConnectionError;

    private IpcSessionStatus? Selected =>
        _selectedProfile is not null && _sessions.TryGetValue(_selectedProfile.Id, out var s) ? s : null;

    public string Status => !ServiceAvailable ? Tr.T("ServiceDown") : Selected?.Description ?? Tr.T("Disconnected");
    public bool IsConnected => ServiceAvailable && Selected?.State == "Connected";
    public bool IsFullTunnel => IsConnected && Selected?.FullTunnel == true;   // pas de split tunnel
    public bool IsConnecting => ServiceAvailable && Selected?.State is "Connecting" or "Disconnecting";
    public bool CanConnectSelected => ServiceAvailable && !_testRunning && HasSelection && !IsConnected && !IsConnecting;
    public long BytesSent => Selected?.BytesSent ?? 0;
    public long BytesReceived => Selected?.BytesReceived ?? 0;
    public DateTime? ConnectedSince => Selected?.ConnectedSince;
    public string? AssignedIp => Selected?.AssignedIp;

    public IReadOnlyList<IpcSessionStatus> ActiveSessions => _sessions.Values.Where(s => s.State != "Disconnected").ToList();
    public IReadOnlyList<IpcSessionStatus> ConnectedSessions => _sessions.Values.Where(s => s.State == "Connected").ToList();
    public bool AnyActive => ServiceAvailable && ActiveSessions.Count > 0;
    public bool AnyConnected => ServiceAvailable && ConnectedSessions.Count > 0;
    public bool IsTestRunning => ServiceAvailable && _testRunning;
    public bool CanTest => ServiceAvailable && !_testRunning && !AnyActive;
    // Linux : les connexions sont gérées par le service, il doit être joignable pour les modifier
    public bool CanEditProfiles => !ServerSideProfiles || ServiceAvailable;

    // Linux : connexion partagée (sans propriétaire) que ce compte peut utiliser mais pas modifier, exporter
    // ni supprimer (root seulement : sudo fortivpn edit). Ce qui lui manque est demandé pour la connexion seulement.
    public bool IsReadOnly(VpnProfile p) => ServerSideProfiles && _readOnly.Contains(p.Id);
    public bool SelectedIsReadOnly => _selectedProfile is not null && IsReadOnly(_selectedProfile);

    public string NameOf(IpcSessionStatus s) =>
        Profiles.FirstOrDefault(p => p.Id == s.ProfileId)?.Name ?? s.ProfileName ?? "?";

    public ProblemInfo? Problem =>
        !ServiceAvailable
            ? new ProblemInfo(Tr.T("ServiceStage"), _client.LastConnectionError ?? Tr.T("ServiceProblemCause"),
                ServerSideProfiles ? Tr.T("ServiceProblemAdviceLinux") : Tr.T("ServiceProblemAdvice"))
            : Selected?.ProblemCause is null ? null
            : new ProblemInfo(Selected.ProblemStage ?? "", Selected.ProblemCause, Selected.ProblemAdvice ?? "");

    public bool ProblemIsError => !ServiceAvailable || Selected?.ProblemIsError == true;

    // Connexion sélectionnée bloquée : ce n'est pas le FortiGate habituel (bouton « Faire confiance au nouveau serveur »)
    public bool ServerChanged => ServiceAvailable && Selected?.ServerChanged == true;

    // Aperçu : connexions et état factices
    internal void LoadPreview(IEnumerable<VpnProfile> profiles, IpcStatus status, IEnumerable<string> log, IEnumerable<Guid>? incomplete = null)
    {
        if (incomplete is not null)
        {
            _missingPsk = new HashSet<Guid>(incomplete);
            _missingPassword = new HashSet<Guid>(incomplete);
        }
        SetProfiles(profiles);
        ApplyStatus(status);
        foreach (var l in log.Reverse()) AppendLog(l);
    }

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
                     nameof(Problem), nameof(ConnectedSince), nameof(ServiceAvailable), nameof(HasSelection),
                     nameof(CanEditProfiles), nameof(ServerChanged), nameof(SelectedIsReadOnly) })
            OnPropertyChanged(n);
    }

    // ---------------------------------------------------------------- journal

    private void AppendLog(string line)
    {
        Log.Insert(0, FortiVpnClient.Core.Diagnostics.LogEntry.Parse(line));
        while (Log.Count > MaxLogLines) Log.RemoveAt(Log.Count - 1);
    }

    public void AddLog(string message) => OnUi(() => AppendLog($"{DateTime.Now:HH:mm:ss}  {message}"));

    public void LogStatus()
    {
        if (!ServiceAvailable) { AddLog(Tr.F("StatusLine", Tr.T("ServiceDown"))); return; }
        var active = ActiveSessions;
        if (active.Count == 0) { AddLog(Tr.F("StatusLine", Tr.T("Disconnected"))); return; }
        foreach (var s in active)
        {
            AddLog(Tr.F("StatusLine", s.Description));
            if (s.State == "Connected")
                AddLog("   " + Tr.F("TrafficLine", s.BytesSent / 1024, s.BytesReceived / 1024, s.AssignedIp));
        }
    }

    // ---------------------------------------------------------------- connexions enregistrées

    public event Action? ProfilesChanged;

    // Windows : relecture du coffre de l'utilisateur. Linux : la liste arrive du service.
    public void ReloadProfiles(Guid? select = null)
    {
        if (!_preview) ReloadProfilesCore(select);
    }

    private void ReloadProfilesCore(Guid? select)
    {
        if (ServerSideProfiles)
        {
            if (select is not null) SelectAfterUpdate = select;
            _ = _client.SendAsync(new IpcRequest { Command = IpcCommand.ListProfiles });
            return;
        }
        try { SetProfiles(ProfileStore.LoadAll(), select); }
        catch (Exception ex) { AddLog(Tr.F("ProfilesUnreadable", ex.Message)); }
    }

    private Guid? SelectAfterUpdate { get; set; }

    private void SetProfiles(IEnumerable<VpnProfile> profiles, Guid? select = null)
    {
        Guid? keep = select ?? SelectAfterUpdate ?? _selectedProfile?.Id;
        SelectAfterUpdate = null;
        Profiles.Clear();
        foreach (var p in profiles.OrderBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase))
            Profiles.Add(new ProfileEntry(p));
        UpdateEntries();
        SelectedProfile = (Profiles.FirstOrDefault(p => p.Id == keep) ?? Profiles.FirstOrDefault())?.Profile;
        ProfilesChanged?.Invoke();
    }

    // Enregistre une connexion. Renvoie null si tout va bien, sinon la liste des erreurs.
    // Les secrets (null = garder l'actuel) sont effacés dans tous les cas.
    public async Task<IReadOnlyList<string>?> SaveProfileAsync(VpnProfile profile, byte[]? psk, byte[]? password)
    {
        if (!ServerSideProfiles)
        {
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

        // Validation locale d'abord (messages immédiats), le service revalide de toute façon
        var problems = profile.Validate();
        if (problems.Count > 0)
        {
            if (psk is not null) Array.Clear(psk);
            if (password is not null) Array.Clear(password);
            return problems;
        }
        SelectAfterUpdate = profile.Id;
        return await RequestAsync(new IpcRequest { Command = IpcCommand.SaveProfile, Profile = profile, Psk = psk, PasswordUtf16 = password });
    }

    // Ce qui manque à une connexion pour se connecter : identifiant vide, PSK ou mot de passe pas encore saisis.
    public MissingSecrets MissingParts(VpnProfile p) => new(
        Identity: string.IsNullOrWhiteSpace(p.Identity),
        Psk: _missingPsk.Contains(p.Id),
        Password: _missingPassword.Contains(p.Id));

    // Enregistre les secrets manquants saisis par l'utilisateur (identifiant éventuel + PSK/mot de passe).
    // null = laisser l'existant. Renvoie null si enregistré, sinon les erreurs.
    public async Task<IReadOnlyList<string>?> CompleteSecretsAsync(VpnProfile profile, string? identity, byte[]? psk, byte[]? password)
    {
        if (identity is not null) profile.Identity = identity;
        return await SaveProfileAsync(profile, psk, password);
    }

    // Import FortiClient : enregistre chaque connexion sans secrets. Renvoie (importées, erreurs).
    public async Task<(int Imported, List<string> Errors)> ImportAsync(IEnumerable<VpnProfile> profiles)
    {
        int ok = 0;
        var errors = new List<string>();
        foreach (var p in profiles)
        {
            if (ServerSideProfiles)
            {
                var e = await RequestAsync(new IpcRequest { Command = IpcCommand.ImportProfile, Profile = p });
                if (e is null) ok++; else errors.AddRange(e.Select(x => Loc.T($"{p.Name} : {x}", $"{p.Name}: {x}")));
            }
            else
            {
                var e = ProfileStore.SaveMetadataOnly(p);
                if (e.Count == 0) ok++; else errors.AddRange(e.Select(x => Loc.T($"{p.Name} : {x}", $"{p.Name}: {x}")));
            }
        }
        if (!ServerSideProfiles) ReloadProfiles();
        return (ok, errors);
    }

    // Export d'une connexion au format .fvpn (chiffré). Renvoie les octets du fichier, ou null + erreurs.
    //  - Windows : secrets lus ici dans le coffre de l'utilisateur ;
    //  - Linux : le service construit le fichier (il a les secrets) et renvoie les octets.
    public async Task<(byte[]? File, IReadOnlyList<string>? Errors)> ExportAsync(VpnProfile profile, string passphrase)
    {
        if (MissingParts(profile).Any)
            return (null, new[] { Tr.T("ExportNoSecrets") });

        if (!ServerSideProfiles)
        {
            byte[]? psk = null, pwd = null;
            try
            {
                psk = ProfileStore.LoadPsk(profile.Id);
                pwd = ProfileStore.LoadPassword(profile.Id);
                var item = new ExchangeItem { Profile = profile, Psk = psk, PasswordUtf16 = pwd };
                return (ProfileExchange.Export(new[] { item }, passphrase), null);
            }
            catch (Exception ex) { return (null, new[] { Tr.F("ExportFailed", ex.Message) }); }
            finally
            {
                if (psk is not null) Array.Clear(psk);
                if (pwd is not null) Array.Clear(pwd);
            }
        }

        var e = await RequestEventAsync(new IpcRequest { Command = IpcCommand.ExportProfile, ProfileId = profile.Id, Passphrase = passphrase });
        if (e is null) return (null, new[] { Tr.T("ServiceUnreachableCmd") });
        if (!e.Ok || e.Blob is null) return (null, (IReadOnlyList<string>?)e.Errors ?? new[] { Tr.T("ExportFailed") });
        return (e.Blob, null);
    }

    // Import d'un fichier .fvpn (octets chiffrés) + mot de passe. Renvoie (importées, erreurs).
    public async Task<(int Imported, List<string> Errors)> ImportBundleAsync(byte[] fileBytes, string passphrase)
    {
        if (!ServerSideProfiles)
        {
            IReadOnlyList<ExchangeItem> items;
            try { items = ProfileExchange.Import(fileBytes, passphrase); }
            catch (Exception ex) { return (0, new List<string> { ex.Message }); }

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
            finally { foreach (var it in items) it.Wipe(); }
            ReloadProfiles();
            return (ok, errors);
        }

        // Linux : le service déchiffre et enregistre. Il refuse un mauvais mot de passe (erreurs renvoyées).
        var result = await RequestAsync(new IpcRequest { Command = IpcCommand.ImportBundle, BundleData = fileBytes, Passphrase = passphrase });
        return result is null ? (1, new List<string>()) : (0, result.ToList());
    }

    public async Task<IReadOnlyList<string>?> DeleteProfileAsync(Guid id)
    {
        if (!ServerSideProfiles)
        {
            try { ProfileStore.Delete(id); ReloadProfiles(); return null; }
            catch (Exception ex) { return new[] { Tr.F("DeleteFailed", ex.Message) }; }
        }
        return await RequestAsync(new IpcRequest { Command = IpcCommand.DeleteProfile, ProfileId = id });
    }

    private async Task<IReadOnlyList<string>?> RequestAsync(IpcRequest request)
    {
        var id = Guid.NewGuid();
        request.RequestId = id;
        var tcs = new TaskCompletionSource<IReadOnlyList<string>?>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = tcs;
        if (!await _client.SendAsync(request))   // efface les secrets dans tous les cas
        {
            _pending.Remove(id);
            return new[] { Tr.T("ServiceUnreachableCmd") };
        }
        var done = await Task.WhenAny(tcs.Task, Task.Delay(10_000));
        if (done != tcs.Task)
        {
            _pending.Remove(id);
            return new[] { Tr.T("ServiceUnreachableCmd") };
        }
        return await tcs.Task;
    }

    // Comme RequestAsync, mais renvoie la réponse complète (pour récupérer le fichier exporté). null = délai dépassé.
    private async Task<IpcEvent?> RequestEventAsync(IpcRequest request)
    {
        var id = Guid.NewGuid();
        request.RequestId = id;
        var tcs = new TaskCompletionSource<IpcEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pendingEvents[id] = tcs;
        if (!await _client.SendAsync(request))
        {
            _pendingEvents.Remove(id);
            return null;
        }
        var done = await Task.WhenAny(tcs.Task, Task.Delay(10_000));
        if (done != tcs.Task)
        {
            _pendingEvents.Remove(id);
            return null;
        }
        try { return await tcs.Task; } catch (OperationCanceledException) { return null; }
    }

    // ---------------------------------------------------------------- commandes

    public void SelectProfile(Guid id) =>
        SelectedProfile = Profiles.FirstOrDefault(p => p.Id == id)?.Profile ?? SelectedProfile;

    // oneTime : ce qui manque à une connexion partagée, saisi pour cette connexion seulement (Linux, jamais
    // enregistré). Ses secrets sont effacés dans tous les cas.
    public Task ConnectAsync(Guid? id = null, OneTimeSecrets? oneTime = null) => SendProfileCommandAsync(IpcCommand.Connect, id, oneTime);
    public Task TestIkeAsync() => SendProfileCommandAsync(IpcCommand.TestIke, null, null);

    public async Task TestTunAsync()
    {
        if (!CanTest) { AddLog(Tr.T(ServiceAvailable ? "TestNeedsIdle" : "ServiceDown")); return; }
        if (!await _client.SendAsync(new IpcRequest { Command = IpcCommand.TestTun }))
            AddLog(Tr.T("ServiceUnreachableCmd"));
    }

    public Task RefreshStatusAsync() => _client.SendAsync(new IpcRequest { Command = IpcCommand.Status });

    public async Task DisconnectAsync(Guid? id = null)
    {
        Guid? target = id ?? _selectedProfile?.Id;
        if (target is null) return;
        if (!await _client.SendAsync(new IpcRequest { Command = IpcCommand.Disconnect, ProfileId = target }))
            AddLog(Tr.T("ServiceUnreachableCmd"));
    }

    // L'utilisateur confirme que le FortiGate a légitimement changé : le service oublie l'empreinte enregistrée
    // (la prochaine connexion réussie enregistrera le serveur joint)
    public async Task TrustServerAsync(Guid? id = null)
    {
        Guid? target = id ?? _selectedProfile?.Id;
        if (target is null) return;
        if (!await _client.SendAsync(new IpcRequest { Command = IpcCommand.TrustServer, ProfileId = target }))
            AddLog(Tr.T("ServiceUnreachableCmd"));
    }

    public async Task DisconnectAllAsync()
    {
        if (!await _client.SendAsync(new IpcRequest { Command = IpcCommand.DisconnectAll }))
            AddLog(Tr.T("ServiceUnreachableCmd"));
    }

    private async Task SendProfileCommandAsync(IpcCommand command, Guid? id, OneTimeSecrets? oneTime)
    {
        var profile = id is { } x ? Profiles.FirstOrDefault(p => p.Id == x)?.Profile : _selectedProfile;
        string? refusal =
            profile is null ? "PickProfile"
            : !ServiceAvailable ? "ServiceDown"
            : (command == IpcCommand.TestIke ? !CanTest
               : _testRunning || _sessions.GetValueOrDefault(profile.Id)?.State is "Connected" or "Connecting" or "Disconnecting")
                ? (command == IpcCommand.TestIke ? "TestNeedsIdle" : "Busy")
            : null;
        if (refusal is not null)
        {
            oneTime?.Wipe();
            AddLog(Tr.T(refusal));
            return;
        }

        var request = new IpcRequest { Command = command, Profile = profile, ProfileId = profile!.Id };
        if (ServerSideProfiles && oneTime is not null)
        {
            // Le service ne s'en sert que pour ce qui manque à son coffre, et ne l'enregistre pas
            request.Identity = oneTime.Identity;
            request.Psk = oneTime.Psk;
            request.PasswordUtf16 = oneTime.Password;   // effacés par l'envoi
        }
        else oneTime?.Wipe();
        if (!ServerSideProfiles)
        {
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
        }
        if (!await _client.SendAsync(request))
            AddLog(Tr.T("ServiceUnreachableCmd"));
    }

    // Quitter avec déconnexion : tout est coupé, attente du retour à « Déconnecté » (au plus 20 s)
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
