using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Windows;
using FortiVpnClient.Core.Ipc;
using Microsoft.Win32;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.Settings;
using FortiVpnClient.App.Updates;
using FortiVpnClient.App.ViewModels;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Theming;
using FortiVpnClient.Core.Updates;
using FortiVpnClient.App.Views;

namespace FortiVpnClient.App;

// Démarrage :
//  - une seule instance par session Windows : relancer l'appli ramène simplement la fenêtre ;
//  - « --tray » (lancement automatique à l'ouverture de session) : icône près de l'horloge seulement ;
//  - fermer la fenêtre la masque ; « Quitter » (menu de l'icône) ferme vraiment l'application ;
//  - service installé : l'appli tourne sans droits admin et pilote le service ;
//    sinon (version portable) : elle se relance en administrateur et fait tourner le moteur elle-même.
public partial class App : Application
{
    private const string InstanceName = @"Local\FortiVpnClient.UI";
    private const string ShowEventName = @"Local\FortiVpnClient.UI.Show";

    private Mutex? _instance;
    private EventWaitHandle? _showEvent;
    private MainViewModel? _vm;
    private MainWindow? _window;
    private TrayIcon? _tray;
    private bool _quitting;

    public App()
    {
        DispatcherUnhandledException += (s, e) =>
        {
            MessageBox.Show(e.Exception.Message, $"{Tr.T("Error")} {AppInfo.DisplayName}",
                MessageBoxButton.OK, MessageBoxImage.Error);
            e.Handled = true;
        };
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Redémarrage après une mise à jour : on attend la fin de l'ancienne instance (verrou d'instance unique,
        // moteur VPN et fichiers « .old » libérés)
        WaitForPreviousInstance(e.Args);

        // Dossier personnel de l'utilisateur. En mode portable l'appli se relance en administrateur (parfois sous un
        // AUTRE compte) : l'instance d'origine transmet le vrai dossier via « --home= » pour les sélecteurs de fichiers.
        var homeArg = e.Args.FirstOrDefault(a => a.StartsWith("--home=", StringComparison.Ordinal));
        UserHome = homeArg is not null ? homeArg["--home=".Length..]
            : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        // Langue et thème choisis par l'utilisateur (rose et français par défaut)
        Settings = UserSettings.Load();
        Tr.I.Language = Loc.Parse(Settings.Language);
        ApplyTheme(Settings.Theme, save: false);

        bool first;
        try { _instance = new Mutex(true, InstanceName, out first); }
        catch (UnauthorizedAccessException) { first = false; }   // instance existante lancée en administrateur
        if (!first)
        {
            // Déjà lancée : on demande à l'instance existante d'afficher sa fenêtre
            try { EventWaitHandle.OpenExisting(ShowEventName).Set(); } catch (Exception) { }
            Shutdown();
            return;
        }

        // Mode portable : pas de service installé, l'application fait elle-même le travail admin
        // « --ui-only » (développement, aperçus) : interface seule, sans moteur ni élévation ; rien ne peut se connecter
        bool uiOnly = e.Args.Contains("--ui-only");
        IsPortable = !ServiceInstalled() && !uiOnly;
        IsServiceMode = !IsPortable && !uiOnly;
        if (IsPortable)
        {
            if (!IsElevated())
            {
                // Relance en administrateur (une demande de confirmation Windows), puis cette instance s'arrête
                // Libère le verrou d'instance unique, sinon l'instance élevée croirait qu'une autre tourne déjà
                _instance?.ReleaseMutex();
                _instance?.Dispose();
                _instance = null;
                RelaunchElevated(e.Args);
                Shutdown();
                return;
            }
            // Restes d'une mise à jour précédente (anciens fichiers renommés en .old), sans attendre ni échouer
            if (Path.GetDirectoryName(Environment.ProcessPath) is { } appDir)
                UpdateInstaller.CleanupLeftovers(appDir);

            // Seul ce même exécutable peut piloter le moteur intégré
            _localHost = new VpnHost(Environment.ProcessPath);
            _localHost.Start();
        }

        _showEvent = CreateShowEvent();
        new Thread(() =>
        {
            while (_showEvent.WaitOne())
                Dispatcher.BeginInvoke(ShowMainWindow);
        }) { IsBackground = true, Name = "Afficher la fenêtre" }.Start();

        // Mises à jour : lecture HTTPS de la dernière publication GitHub ; en version portable, installation
        // proposée (téléchargement seulement après confirmation de l'utilisateur)
        Updates = new UpdateMonitor(Settings, Settings.Save);

        _vm = new MainViewModel();
        _vm.ServiceUpdateReceived += OnServiceUpdate;
        _window = new MainWindow(_vm, this);
        _tray = new TrayIcon(_vm, ShowMainWindow, QuitAsync);
        Updates.Notify += (title, text) =>
        {
            if (CanInstallUpdates)
                _tray?.ShowTip(title, text + "\n" + Tr.T("UpdateClickToInstall"),
                    () => Dispatcher.BeginInvoke(() => OfferUpdate(_window)));
            else
                _tray?.ShowTip(title, text);
        };
        Updates.Start();

        if (e.Args.Contains("--updated"))
            _vm.AddLog(Tr.F("UpdateInstalled", UpdateMonitor.CurrentVersionText));

        // Relancée après une mise à jour par le service : succès si cette instance est la version visée,
        // sinon la raison arrivera avec le résultat envoyé par le service (OnServiceUpdate)
        var after = e.Args.FirstOrDefault(a => a.StartsWith("--after-update=", StringComparison.Ordinal));
        if (after is not null && UpdateChecker.ParseTag(after["--after-update=".Length..]) is { } target)
        {
            if (!UpdateChecker.IsNewer(target, UpdateMonitor.CurrentVersion))
                _vm.AddLog(Tr.F("UpdateInstalled", UpdateMonitor.CurrentVersionText));
            else
                _awaitingUpdateResult = target;
        }

        if (!e.Args.Contains("--tray"))
            ShowMainWindow();
    }

    // ---------------------------------------------------------------- thème et langue

    public UserSettings Settings { get; private set; } = new();

    // Vérification des nouvelles versions (pastille, notification, fenêtre À propos)
    public UpdateMonitor Updates { get; private set; } = null!;

    // Dossier personnel réel de l'utilisateur (conservé même quand l'appli tourne sous un compte admin différent)
    public string UserHome { get; private set; } = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    public string? UserDownloads
    {
        get
        {
            string d = System.IO.Path.Combine(UserHome, "Downloads");
            return System.IO.Directory.Exists(d) ? d : (System.IO.Directory.Exists(UserHome) ? UserHome : null);
        }
    }

    // Remplace la palette active (dictionnaire n°0) : toutes les couleurs en DynamicResource suivent
    // Thème « Personnalisé » : palette calculée à partir des couleurs enregistrées (Settings.Custom*).
    // save: false sert aussi à l'aperçu en direct de la fenêtre « Couleurs ».
    public void ApplyTheme(AppTheme theme, bool save = true)
    {
        // Retire l'éventuelle surcouche carnaval précédente avant de (re)poser la palette, pour revenir
        // proprement en changeant de thème ou en coupant le carnaval.
        RemoveCarnivalOverlay();

        // Le thème Madras n'est proposé et affiché que pendant la saison du carnaval (Épiphanie →
        // mercredi des Cendres), déterminée par la date. Hors saison, on affiche le thème par défaut
        // même si « Madras » reste enregistré (il réapparaîtra au prochain carnaval).
        var shown = theme == AppTheme.Madras && !CarnivalSeason.IsActive(DateTime.Now) ? AppTheme.Pink : theme;

        if (shown == AppTheme.Custom)
        {
            Resources.MergedDictionaries[0] = Themes.CustomThemeResources.Create(Settings.BuildCustomPalette());
        }
        else
        {
            string file = shown switch
            {
                AppTheme.Dark => "Palette.Dark.xaml",
                AppTheme.Light => "Palette.Light.xaml",
                AppTheme.Madras => "Palette.Madras.xaml",
                _ => "Palette.Pink.xaml"
            };
            Resources.MergedDictionaries[0] = new ResourceDictionary
            {
                Source = new Uri($"pack://application:,,,/Themes/{file}")
            };
        }

        // Mode carnaval actif : on recolore uniquement l'accent (logo, bouton principal, pastilles de chip…)
        // par-dessus le thème choisi, en gardant fond, texte et cartes pour la lisibilité.
        if (Settings.CarnivalActive(DateTime.Now))
            ApplyCarnivalOverlay();

        Settings.Theme = theme;
        if (save) Settings.Save();
        ThemeChanged?.Invoke();
    }

    // Surcouche carnaval : dictionnaire ajouté EN DERNIER dans MergedDictionaries, si bien qu'un DynamicResource
    // résout « Rose », « RoseDark », « RoseDeep » et « RoseGradient » vers ces valeurs vives (le dernier dictionnaire
    // qui définit une clé l'emporte). Référence gardée pour pouvoir la retirer ensuite.
    private ResourceDictionary? _carnivalOverlay;

    private void ApplyCarnivalOverlay()
    {
        var d = new ResourceDictionary();
        d["Rose"] = Brush(CarnivalColors.Accent);
        d["RoseDark"] = Brush(CarnivalColors.AccentDark);
        d["RoseDeep"] = Brush(CarnivalColors.AccentDeep);

        var gradient = new System.Windows.Media.LinearGradientBrush
        {
            StartPoint = new Point(0, 0),
            EndPoint = new Point(1, 1)
        };
        gradient.GradientStops.Add(new System.Windows.Media.GradientStop(ParseColor(CarnivalColors.GradientFrom), 0));
        gradient.GradientStops.Add(new System.Windows.Media.GradientStop(ParseColor(CarnivalColors.GradientMid), 0.5));
        gradient.GradientStops.Add(new System.Windows.Media.GradientStop(ParseColor(CarnivalColors.GradientTo), 1));
        gradient.Freeze();
        d["RoseGradient"] = gradient;

        _carnivalOverlay = d;
        Resources.MergedDictionaries.Add(d);
    }

    private void RemoveCarnivalOverlay()
    {
        if (_carnivalOverlay is null) return;
        Resources.MergedDictionaries.Remove(_carnivalOverlay);
        _carnivalOverlay = null;
    }

    private static System.Windows.Media.Color ParseColor(string hex) =>
        (System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString(hex);

    private static System.Windows.Media.SolidColorBrush Brush(string hex)
    {
        var b = new System.Windows.Media.SolidColorBrush(ParseColor(hex));
        b.Freeze();
        return b;
    }

    // Aperçu en direct de la fenêtre « Couleurs » : palette affichée SANS toucher aux préférences, si bien qu'un
    // enregistrement venu d'ailleurs pendant l'aperçu garde le thème validé. ApplyTheme(Settings.Theme) l'annule.
    public void PreviewCustomTheme(string accent, bool dark, string? tint)
    {
        Resources.MergedDictionaries[0] = Themes.CustomThemeResources.Create(CustomPalette.FromSettings(accent, dark, tint));
        ThemeChanged?.Invoke();
    }

    // Couleurs changées : les fenêtres recalculent ce qu'elles colorent en code
    public event Action? ThemeChanged;

    public void ApplyLanguage(UiLanguage language)
    {
        Tr.I.Language = language;
        Settings.Language = Loc.Code;
        Settings.Save();
        _ = _vm?.RefreshStatusAsync();   // le service renvoie l'état dans la nouvelle langue
    }

    // ---------------------------------------------------------------- mode portable / installé

    private VpnHost? _localHost;

    // true : pas de service Windows installé, l'application a son propre moteur (elle tourne en administrateur)
    public bool IsPortable { get; private set; }

    private static bool ServiceInstalled()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + InstalledUpdate.ServiceName);
        return key is not null;
    }

    private static bool IsElevated() =>
        new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

    private static void RelaunchElevated(string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo(Environment.ProcessPath!)
            {
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = AppContext.BaseDirectory
            };
            foreach (var a in args.Where(a => a == "--tray")) psi.ArgumentList.Add(a);
            // Transmet le vrai dossier personnel : l'instance élevée peut tourner sous un autre compte admin
            if (!args.Any(a => a.StartsWith("--home=", StringComparison.Ordinal)))
                psi.ArgumentList.Add("--home=" + Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            Process.Start(psi);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)   // l'utilisateur a refusé
        {
            MessageBox.Show(Tr.T("PortableElevation"),
                AppInfo.DisplayName, MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    // Événement « affiche ta fenêtre » : accessible aussi depuis une instance non élevée de la même session
    private static EventWaitHandle CreateShowEvent()
    {
        var security = new EventWaitHandleSecurity();
        security.AddAccessRule(new EventWaitHandleAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            EventWaitHandleRights.Synchronize | EventWaitHandleRights.Modify, AccessControlType.Allow));
        security.AddAccessRule(new EventWaitHandleAccessRule(
            WindowsIdentity.GetCurrent().User!, EventWaitHandleRights.FullControl, AccessControlType.Allow));
        return EventWaitHandleAcl.Create(false, EventResetMode.AutoReset, ShowEventName, out _, security);
    }

    public void ShowMainWindow()
    {
        if (_window is null) return;
        _window.Show();
        if (_window.WindowState == WindowState.Minimized)
            _window.WindowState = WindowState.Normal;
        _window.Activate();
    }

    // Fenêtre fermée par la croix : elle reste disponible près de l'horloge
    private bool _hintShown;
    public void OnWindowHidden()
    {
        if (_hintShown) return;
        _hintShown = true;
        _tray?.ShowTip(AppInfo.DisplayName, Tr.T("TrayHidden"));
    }

    public bool IsQuitting => _quitting;

    public async Task QuitAsync()
    {
        if (_quitting || _vm is null) return;

        if (_vm.AnyActive)
        {
            var answer = MessageBox.Show(
                Tr.T("QuitConfirm"),
                AppInfo.DisplayName, MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.Yes);
            if (answer != MessageBoxResult.Yes) return;
            await _vm.DisconnectAndWaitAsync();
        }

        await StopAndExitAsync(null);
    }

    // ---------------------------------------------------------------- installation des mises à jour

    private UpdateInstallWindow? _updateWindow;

    // true : version installée (service Windows), l'application le pilote sans droits admin
    public bool IsServiceMode { get; private set; }

    // Installation intégrée :
    //  - version portable : l'application (en administrateur) télécharge et remplace ses propres fichiers ;
    //  - version installée : le service (compte Système) télécharge, vérifie et remplace les fichiers de
    //    Program Files, puis redémarre ; l'application se relance ensuite toute seule (OnServiceUpdate).
    public bool CanInstallUpdates => IsPortable || IsServiceMode;

    public bool HasActiveVpn => _vm?.AnyActive == true;

    // Dossier à mettre à jour : celui de FortiVpnClient.exe, et seulement s'il s'agit de la version portable
    // (exécutable unique : pas de FortiVpnClient.dll à côté, comme dans une compilation de développement)
    public string? UpdateTargetDirectory
    {
        get
        {
            string? exe = Environment.ProcessPath;
            string? dir = Path.GetDirectoryName(exe);
            if (exe is null || dir is null || !IsPortable) return null;
            if (!string.Equals(Path.GetFileName(exe), UpdateInstaller.ExeName, StringComparison.OrdinalIgnoreCase)) return null;
            if (File.Exists(Path.Combine(dir, "FortiVpnClient.dll"))) return null;
            return dir;
        }
    }

    // Propose d'installer la version disponible (une seule fenêtre à la fois)
    public void OfferUpdate(Window? owner)
    {
        var info = Updates.Available;
        if (info is null || _quitting) return;
        if (!CanInstallUpdates)
        {
            Updates.OpenReleasePage();
            return;
        }
        if (_updateWindow is not null)
        {
            _updateWindow.Activate();
            return;
        }
        if (owner is null or Views.MainWindow) ShowMainWindow();
        _updateWindow = new UpdateInstallWindow(this, info);
        if (owner is { IsVisible: true }) _updateWindow.Owner = owner;
        else _updateWindow.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        try { _updateWindow.ShowDialog(); }
        finally { _updateWindow = null; }
    }

    // Nouveaux fichiers en place : déconnexion propre (routes et DNS rétablis), arrêt du moteur, puis lancement
    // de la nouvelle version, qui attend la fin de cette instance avant de démarrer
    public async Task RestartAfterUpdateAsync()
    {
        if (_quitting || _vm is null) return;
        await _vm.DisconnectAndWaitAsync();
        await StopAndExitAsync(() => StartUpdatedInstance());
    }

    private void StartUpdatedInstance()
    {
        try
        {
            string exe = Path.Combine(UpdateTargetDirectory ?? AppContext.BaseDirectory, UpdateInstaller.ExeName);
            // Lancée depuis ce processus administrateur : la nouvelle instance l'est aussi (pas de nouvelle demande)
            var psi = new ProcessStartInfo(exe)
            {
                UseShellExecute = true,
                WorkingDirectory = Path.GetDirectoryName(exe)!
            };
            psi.ArgumentList.Add("--home=" + UserHome);
            psi.ArgumentList.Add("--wait-pid=" + Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
            psi.ArgumentList.Add("--updated");
            using var _ = Process.Start(psi);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException)
        {
            MessageBox.Show(Tr.F("UpdateRestartFailed", ex.Message), AppInfo.DisplayName, MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    // ---------------------------------------------------------------- mise à jour par le service (version installée)

    private const string ServiceName = InstalledUpdate.ServiceName;
    private static readonly TimeSpan ServiceStopWait = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan ServiceBackWait = TimeSpan.FromMinutes(3);
    private static readonly TimeSpan ServiceSettle = TimeSpan.FromSeconds(8);

    private bool _serviceUpdateRestarting;
    private CancellationTokenSource? _serviceUpdateWait;
    private Version? _awaitingUpdateResult;   // relancée après une mise à jour qui n'a pas abouti : on attend la raison

    // Étapes envoyées par le service à toutes les applications (fil de l'interface)
    public event Action<IpcUpdateStatus>? ServiceUpdateReceived;

    public Task<bool> RequestServiceUpdateAsync() => _vm?.RequestServiceUpdateAsync() ?? Task.FromResult(false);
    public Task<bool> CancelServiceUpdateAsync() => _vm?.CancelServiceUpdateAsync() ?? Task.FromResult(false);

    private void OnServiceUpdate(IpcUpdateStatus s)
    {
        if (!IsServiceMode || _quitting) return;
        switch (s.Stage)
        {
            case IpcUpdateStage.Applying when !_serviceUpdateRestarting:
                // Le service va s'arrêter puis revenir en nouvelle version : cette application se relancera
                // (ses fichiers sont remplacés aussi), quelle que soit l'instance qui a demandé la mise à jour
                _serviceUpdateRestarting = true;
                _vm?.AddLog(Tr.F("UpdateServiceApplyingLog", s.Version ?? "?"));
                _ = RestartAfterServiceUpdateAsync(s.Version);
                break;

            case IpcUpdateStage.Failed when _serviceUpdateRestarting:
                // L'assistant a échoué sans arrêter le service : rien n'a changé, pas de relance
                _serviceUpdateWait?.Cancel();
                _serviceUpdateRestarting = false;
                break;

            case IpcUpdateStage.Failed when _awaitingUpdateResult is not null:
                _awaitingUpdateResult = null;
                Dispatcher.BeginInvoke(() =>
                {
                    var answer = MessageBox.Show(Tr.F("UpdateServiceFailedAfterRestart", s.Version ?? "?", s.Error ?? "?"),
                        AppInfo.DisplayName, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
                    if (answer == MessageBoxResult.Yes) Updates.OpenReleasePage();
                });
                break;

            case IpcUpdateStage.Done when _awaitingUpdateResult is not null:
                _awaitingUpdateResult = null;
                break;
        }
        ServiceUpdateReceived?.Invoke(s);
    }

    // Attend que le service s'arrête puis revienne (et reste démarré quelques secondes : l'assistant peut encore
    // revenir à l'ancienne version), puis relance l'application depuis Program Files avec ses nouveaux fichiers.
    // L'application tourne sans droits dans la session de l'utilisateur : c'est elle qui se relance, pas l'assistant.
    private async Task RestartAfterServiceUpdateAsync(string? version)
    {
        var wait = _serviceUpdateWait = new CancellationTokenSource();
        bool back = false;
        try
        {
            using var sc = new System.ServiceProcess.ServiceController(ServiceName);
            var start = DateTime.UtcNow;
            DateTime? stoppedAt = null, runningSince = null;
            while (true)
            {
                await Task.Delay(500, wait.Token);
                bool running;
                try
                {
                    sc.Refresh();
                    running = sc.Status == System.ServiceProcess.ServiceControllerStatus.Running;
                }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception) { running = false; }

                var now = DateTime.UtcNow;
                if (stoppedAt is null)
                {
                    // Service arrêté (ou canal perdu : processus du service terminé)
                    if (!running || _vm?.ServiceAvailable == false) stoppedAt = now;
                    else if (now - start > ServiceStopWait) break;
                    continue;
                }
                if (!running)
                {
                    runningSince = null;
                    if (now - stoppedAt > ServiceBackWait) break;
                    continue;
                }
                runningSince ??= now;
                if (now - runningSince >= ServiceSettle)
                {
                    back = true;
                    break;
                }
            }
        }
        catch (OperationCanceledException) { return; }   // échec annoncé par le service : rien n'a changé
        finally
        {
            if (ReferenceEquals(_serviceUpdateWait, wait)) _serviceUpdateWait = null;
            wait.Dispose();
        }

        if (_quitting) return;
        if (!back)
            MessageBox.Show(Tr.T("UpdateServiceNotBack"), AppInfo.DisplayName, MessageBoxButton.OK, MessageBoxImage.Warning);
        // Relance dans tous les cas : la nouvelle instance utilise les fichiers en place et rejoint le service
        bool hidden = _window is null || !_window.IsVisible;
        await StopAndExitAsync(() => StartInstalledInstance(version, hidden));
    }

    private void StartInstalledInstance(string? version, bool tray)
    {
        try
        {
            // Dossier de départ de cette instance (Program Files\FortiVpnClient) : l'exécutable y a été remplacé
            string exe = Path.Combine(AppContext.BaseDirectory, UpdateInstaller.ExeName);
            var psi = new ProcessStartInfo(exe)
            {
                UseShellExecute = true,
                WorkingDirectory = Path.GetDirectoryName(exe)!
            };
            psi.ArgumentList.Add("--wait-pid=" + Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
            if (UpdateChecker.ParseTag(version) is { } v)
                psi.ArgumentList.Add("--after-update=" + v.ToString(3));
            if (tray) psi.ArgumentList.Add("--tray");
            using var _ = Process.Start(psi);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException)
        {
            MessageBox.Show(Tr.F("UpdateRestartFailed", ex.Message), AppInfo.DisplayName, MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    // « --wait-pid=<n> » : attend (30 s au plus) la fin de l'instance précédente
    private static void WaitForPreviousInstance(string[] args)
    {
        var arg = args.FirstOrDefault(a => a.StartsWith("--wait-pid=", StringComparison.Ordinal));
        if (arg is null || !int.TryParse(arg["--wait-pid=".Length..], NumberStyles.None, CultureInfo.InvariantCulture, out int pid)
            || pid == Environment.ProcessId)
            return;
        try
        {
            using var previous = Process.GetProcessById(pid);
            previous.WaitForExit(TimeSpan.FromSeconds(30));
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception) { }   // déjà terminée
    }

    // Arrêt complet ; beforeExit est appelé une fois le moteur arrêté, juste avant la fin du processus
    private async Task StopAndExitAsync(Action? beforeExit)
    {
        _quitting = true;
        Updates.Dispose();
        if (_localHost is not null)
            await _localHost.StopAsync();   // mode portable : moteur intégré arrêté (déconnexion propre)
        _tray?.Dispose();
        _window?.Close();
        _vm?.Dispose();
        _instance?.ReleaseMutex();
        beforeExit?.Invoke();
        Shutdown();
    }
}
