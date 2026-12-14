using System.ComponentModel;
using System.Diagnostics;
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
        IsPortable = !ServiceInstalled() && !e.Args.Contains("--ui-only");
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

        // Mises à jour : simple lecture HTTPS de la dernière publication GitHub (rien n'est téléchargé)
        Updates = new UpdateMonitor(Settings, Settings.Save);

        _vm = new MainViewModel();
        _window = new MainWindow(_vm, this);
        _tray = new TrayIcon(_vm, ShowMainWindow, QuitAsync);
        Updates.Notify += (title, text) => _tray?.ShowTip(title, text);
        Updates.Start();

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
    public void ApplyTheme(AppTheme theme, bool save = true)
    {
        string file = theme switch
        {
            AppTheme.Dark => "Palette.Dark.xaml",
            AppTheme.Light => "Palette.Light.xaml",
            _ => "Palette.Pink.xaml"
        };
        Resources.MergedDictionaries[0] = new ResourceDictionary
        {
            Source = new Uri($"pack://application:,,,/Themes/{file}")
        };
        Settings.Theme = theme;
        if (save) Settings.Save();
    }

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
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\FortiVpnClientService");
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

        _quitting = true;
        Updates.Dispose();
        if (_localHost is not null)
            await _localHost.StopAsync();   // mode portable : moteur intégré arrêté (déconnexion propre)
        _tray?.Dispose();
        _window?.Close();
        _vm.Dispose();
        _instance?.ReleaseMutex();
        Shutdown();
    }
}
