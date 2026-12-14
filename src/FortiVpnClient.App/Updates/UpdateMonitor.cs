using FortiVpnClient.App.Localization;
using FortiVpnClient.App.Settings;
using FortiVpnClient.Core.Updates;

namespace FortiVpnClient.App.Updates;

public enum UpdateState { Unknown, Checking, UpToDate, Available, Failed }

// Surveille les nouvelles versions pour l'interface (commun aux applications Windows et Linux) :
//  - première vérification ~5 s après le démarrage, puis toutes les 24 h, si l'utilisateur l'a permis ;
//  - une notification par nouvelle version (mémorisée dans les préférences), jamais répétée ;
//  - « Vérifier maintenant » (fenêtre À propos) fonctionne même si la vérification automatique est coupée.
// Créé et utilisé sur le fil de l'interface : les suites des await y reviennent (contexte de synchronisation).
public sealed class UpdateMonitor : IDisposable
{
    private static readonly TimeSpan FirstDelay = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan Interval = TimeSpan.FromHours(24);

    private readonly UserSettings _settings;
    private readonly Action _saveSettings;
    private readonly CancellationTokenSource _stop = new();
    private bool _started;

    public UpdateMonitor(UserSettings settings, Action saveSettings)
    {
        _settings = settings;
        _saveSettings = saveSettings;
    }

    public UpdateState State { get; private set; } = UpdateState.Unknown;
    public UpdateInfo? Latest { get; private set; }

    // Version plus récente disponible (pastille de la barre latérale), sinon null
    public UpdateInfo? Available => State == UpdateState.Available ? Latest : null;

    public static Version CurrentVersion => UpdateChecker.CurrentVersion;
    public static string CurrentVersionText => CurrentVersion.ToString(3);

    public bool AutoCheck
    {
        get => _settings.CheckForUpdates;
        set
        {
            if (_settings.CheckForUpdates == value) return;
            _settings.CheckForUpdates = value;
            _saveSettings();
        }
    }

    // État changé (fil de l'interface)
    public event Action? Changed;

    // Nouvelle version à signaler : titre, texte (une seule fois par version)
    public event Action<string, string>? Notify;

    public void Start()
    {
        if (_started) return;
        _started = true;
        _ = LoopAsync(_stop.Token);
    }

    private async Task LoopAsync(CancellationToken stop)
    {
        try
        {
            await Task.Delay(FirstDelay, stop);
            while (!stop.IsCancellationRequested)
            {
                if (_settings.CheckForUpdates)
                    await CheckNowAsync();
                await Task.Delay(Interval, stop);
            }
        }
        catch (OperationCanceledException) { }
    }

    public async Task CheckNowAsync()
    {
        if (State == UpdateState.Checking) return;
        State = UpdateState.Checking;
        Changed?.Invoke();

        var info = await UpdateChecker.CheckAsync(_stop.Token);
        if (_stop.IsCancellationRequested) return;
        Apply(info);
    }

    private void Apply(UpdateInfo? info)
    {
        if (info is null)
        {
            // Échec : on garde une version déjà trouvée (la pastille ne disparaît pas sur une coupure réseau)
            State = Latest?.IsNewer == true ? UpdateState.Available : UpdateState.Failed;
            Changed?.Invoke();
            return;
        }
        Latest = info;
        State = info.IsNewer ? UpdateState.Available : UpdateState.UpToDate;
        Changed?.Invoke();

        string version = info.Latest.ToString(3);
        if (info.IsNewer && _settings.LastNotifiedVersion != version)
        {
            _settings.LastNotifiedVersion = version;
            _saveSettings();
            Notify?.Invoke(Tr.T("UpdateAvailableTitle"), Tr.F("UpdateAvailableText", version, CurrentVersionText));
        }
    }

    // Aperçu de développement : version factice, aucun accès réseau
    public void SetPreview(Version latest)
    {
        _stop.Cancel();
        Latest = new UpdateInfo(latest, UpdateChecker.ReleasesUrl + "/tag/v" + latest.ToString(3), true);
        State = UpdateState.Available;
        Changed?.Invoke();
    }

    // Ouvre la page de la nouvelle version (lien validé), sinon la liste des publications
    public void OpenReleasePage() =>
        UpdateChecker.OpenInBrowser(Latest is { IsNewer: true } l ? l.Url : UpdateChecker.ReleasesUrl);

    public void OpenRepository() => UpdateChecker.OpenInBrowser(UpdateChecker.RepoUrl);

    // Ligne d'état de la fenêtre À propos
    public string StatusText => State switch
    {
        UpdateState.Checking => Tr.T("UpdateChecking"),
        UpdateState.UpToDate => Tr.T("UpdateUpToDate"),
        UpdateState.Available => Tr.F("UpdateNewVersion", "v" + Latest!.Latest.ToString(3)),
        UpdateState.Failed => Tr.T("UpdateFailed"),
        _ => ""
    };

    // Arrête les vérifications (le jeton reste lisible : une vérification en cours se termine sans effet)
    public void Dispose() => _stop.Cancel();
}
