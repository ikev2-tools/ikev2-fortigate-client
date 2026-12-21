using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Threading;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.Settings;
using FortiVpnClient.App.Updates;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Platform;
using FortiVpnClient.Desktop.Themes;
using FortiVpnClient.Desktop.ViewModels;
using FortiVpnClient.Desktop.Views;

namespace FortiVpnClient.Desktop;

// Démarrage de l'application graphique :
//  - une seule instance : relancer l'application ramène la fenêtre ;
//  - « --tray » : icône seulement ; fermer la fenêtre la masque, « Quitter » (icône) ferme l'application ;
//  - les connexions vivent dans le service : fermer l'application ne coupe rien.
public partial class App : Application
{
    private DesktopViewModel? _vm;
    private MainWindow? _window;
    private TrayIcon? _tray;
    private string? _traySignature;   // contenu du menu affiché (reconstruit seulement s'il change)
    private WindowIcon? _iconOn, _iconOff;
    private bool _quitting;

    public UserSettings Settings { get; private set; } = new();

    // Vérification des nouvelles versions (pastille, notification, fenêtre À propos)
    public UpdateMonitor Updates { get; private set; } = null!;

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is not IClassicDesktopStyleApplicationLifetime desktop)
        {
            base.OnFrameworkInitializationCompleted();
            return;
        }
        string[] args = desktop.Args ?? Array.Empty<string>();

        Settings = UserSettings.Load();
        Tr.I.Language = Loc.Parse(Settings.Language);
        Palettes.Apply(this, Settings);
        Updates = new UpdateMonitor(Settings, Settings.Save);

        int preview = Array.IndexOf(args, "--preview");
        int previewAbout = Array.IndexOf(args, "--preview-about");
        if (preview >= 0 || previewAbout >= 0)
        {
            var rest = args.Skip(Math.Max(preview, previewAbout) + 1);
            RunPreview(desktop, (previewAbout >= 0 ? rest.Append("about") : rest).ToArray());
            base.OnFrameworkInitializationCompleted();
            return;
        }

        _vm = new DesktopViewModel();
        _vm.Notify += ShowNotification;
        _window = new MainWindow(_vm, this);
        CreateTray();
        SingleInstance.Listen(() => Dispatcher.UIThread.Post(ShowMainWindow));

        // Mises à jour : simple lecture HTTPS de la dernière publication GitHub (rien n'est téléchargé)
        Updates.Notify += (title, text) => ShowNotification(title, text, false);
        Updates.Start();

        if (!args.Contains("--tray"))
            ShowMainWindow();
        base.OnFrameworkInitializationCompleted();
    }

    // ---------------------------------------------------------------- thème et langue

    // Personnalisé : couleurs de Settings.Custom* ; save: false sert à l'aperçu en direct de la fenêtre « Couleurs »
    public void ApplyTheme(AppTheme theme, bool save = true)
    {
        Settings.Theme = theme;
        Palettes.Apply(this, Settings);
        if (save) Settings.Save();
        ThemeChanged?.Invoke();
    }

    // Aperçu en direct de la fenêtre « Couleurs » : palette affichée SANS toucher aux préférences, si bien qu'un
    // enregistrement venu d'ailleurs pendant l'aperçu garde le thème validé. ApplyTheme(Settings.Theme) l'annule.
    public void PreviewCustomTheme(string accent, bool dark, string? tint)
    {
        Palettes.ApplyCustom(this, FortiVpnClient.Core.Theming.CustomPalette.FromSettings(accent, dark, tint));
        ThemeChanged?.Invoke();
    }

    // Couleurs changées : les fenêtres recalculent ce qu'elles colorent en code
    public event Action? ThemeChanged;

    public void ApplyLanguage(UiLanguage language)
    {
        Tr.I.Language = language;
        Loc.Language = language;
        Settings.Language = Loc.Code;
        Settings.Save();
        RebuildTrayMenu();
        _ = _vm?.RefreshStatusAsync();   // le service renvoie l'état dans la nouvelle langue
    }

    // ---------------------------------------------------------------- fenêtre

    public bool IsQuitting => _quitting;

    public void ShowMainWindow()
    {
        if (_window is null) return;
        _window.Show();
        if (_window.WindowState == WindowState.Minimized)
            _window.WindowState = WindowState.Normal;
        _window.Activate();
    }

    public void Quit()
    {
        if (_quitting) return;
        _quitting = true;
        Updates.Dispose();
        if (_tray is not null) _tray.IsVisible = false;
        _window?.Close();
        _vm?.Dispose();
        (ApplicationLifetime as IClassicDesktopStyleApplicationLifetime)?.Shutdown();
    }

    // ---------------------------------------------------------------- icône près de l'horloge

    private static WindowIcon LoadIcon(string name) =>
        new(AssetLoader.Open(new Uri($"avares://fortivpn-gui/Assets/{name}")));

    private void CreateTray()
    {
        _iconOn = LoadIcon("tray-on.png");
        _iconOff = LoadIcon("tray-off.png");
        _tray = new TrayIcon { Icon = _iconOff, IsVisible = true };
        _tray.Clicked += (_, _) => ShowMainWindow();
        TrayIcon.SetIcons(this, new TrayIcons { _tray });

        _vm!.PropertyChanged += OnVmChanged;
        _vm.ProfilesChanged += RebuildTrayMenu;
        RebuildTrayMenu();
    }

    private void OnVmChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(DesktopViewModel.AnyConnected) or nameof(DesktopViewModel.AnyActive)
            or nameof(DesktopViewModel.ServiceAvailable) or nameof(DesktopViewModel.Status))
            RebuildTrayMenu();
    }

    private void RebuildTrayMenu()
    {
        if (_tray is null || _vm is null) return;
        var connected = _vm.ConnectedSessions;
        _tray.Icon = _vm.AnyConnected ? _iconOn : _iconOff;
        string state = !_vm.ServiceAvailable ? Tr.T("TrayServiceDown")
            : connected.Count > 1 ? Tr.F("TrayConnectedMany", connected.Count)
            : connected.Count == 1 ? Tr.F("TrayConnected", _vm.NameOf(connected[0]))
            : _vm.AnyActive ? Tr.T("TrayConnecting")
            : Tr.T("TrayDisconnected");
        _tray.ToolTipText = $"{AppInfo.DisplayName} : {state}";

        // Le service envoie l'état toutes les secondes une fois connecté (compteurs). Remplacer le menu à chaque fois
        // le casse sous Linux : le bureau recharge le menu affiché, qui s'ouvre une fois sur deux, et un clic vise une
        // entrée de l'ancien menu (« Déconnecter » sans effet). On ne le reconstruit donc que si son contenu change.
        var active = _vm.ActiveSessions;
        string signature = string.Join("\n", new[]
            {
                state, Tr.T("Connect"), _vm.ServiceAvailable.ToString(), _vm.IsTestRunning.ToString()
            }
            .Concat(_vm.Profiles.Select(p => $"p {p.Id} {p.IsActive} {p.Name}"))
            .Concat(active.Select(s => $"s {s.ProfileId} {_vm.NameOf(s)}")));
        if (signature == _traySignature && _tray.Menu is not null) return;
        _traySignature = signature;

        var menu = new NativeMenu();
        menu.Add(new NativeMenuItem($"{AppInfo.DisplayName} — {state}") { IsEnabled = false });
        menu.Add(new NativeMenuItemSeparator());

        var open = new NativeMenuItem(Tr.T("TrayOpen"));
        open.Click += (_, _) => ShowMainWindow();
        menu.Add(open);

        var connect = new NativeMenuItem(Tr.T("Connect")) { Menu = new NativeMenu() };
        foreach (var p in _vm.Profiles.Where(p => !p.IsActive))
        {
            var id = p.Id;
            var item = new NativeMenuItem(p.Name);
            item.Click += async (_, _) => { _vm.SelectProfile(id); await ConnectFromTrayAsync(id); };
            connect.Menu.Add(item);
        }
        connect.IsEnabled = _vm.ServiceAvailable && !_vm.IsTestRunning && connect.Menu.Items.Count > 0;
        menu.Add(connect);

        var disconnect = new NativeMenuItem(Tr.T("Disconnect")) { Menu = new NativeMenu() };
        foreach (var s in active)
        {
            var id = s.ProfileId;
            var item = new NativeMenuItem(_vm.NameOf(s));
            item.Click += async (_, _) => await _vm.DisconnectAsync(id);
            disconnect.Menu.Add(item);
        }
        if (active.Count > 1)
        {
            disconnect.Menu.Add(new NativeMenuItemSeparator());
            var all = new NativeMenuItem(Tr.T("DisconnectAll"));
            all.Click += async (_, _) => await _vm.DisconnectAllAsync();
            disconnect.Menu.Add(all);
        }
        disconnect.IsEnabled = active.Count > 0;
        menu.Add(disconnect);

        menu.Add(new NativeMenuItemSeparator());
        var quit = new NativeMenuItem(Tr.T("TrayQuit"));
        quit.Click += (_, _) => Quit();
        menu.Add(quit);

        _tray.Menu = menu;
    }

    // Connexion depuis le menu de l'icône : comme le bouton de la fenêtre, demande d'abord ce qui manque
    // (pour cette connexion seulement si la connexion est partagée et que ce compte ne peut pas la modifier)
    private async Task ConnectFromTrayAsync(Guid id)
    {
        if (_vm is null) return;
        OneTimeSecrets? oneTime = null;
        var profile = _vm.Profiles.FirstOrDefault(p => p.Id == id)?.Profile;
        if (profile is not null && _window is not null && _vm.MissingParts(profile) is { Any: true } missing)
        {
            ShowMainWindow();
            var dialog = new CompleteConnectionWindow(_vm, profile, missing, oneTime: _vm.IsReadOnly(profile));
            if (!await dialog.ShowDialog<bool>(_window)) return;
            oneTime = dialog.OneTime;
        }
        await _vm.ConnectAsync(id, oneTime);   // efface oneTime
    }

    // Notification du bureau (Linux : notify-send, s'il est installé)
    private static void ShowNotification(string title, string text, bool isError)
    {
        if (!OperatingSystem.IsLinux() || !File.Exists("/usr/bin/notify-send")) return;
        _ = ProcessRunner.RunAsync("/usr/bin/notify-send", new[]
        {
            "--app-name=" + AppInfo.DisplayName,
            "--urgency=" + (isError ? "critical" : "normal"),
            "--", title, text
        });
    }

    // ---------------------------------------------------------------- aperçu (développement)

    // « --preview <pink|dark|light|custom…> <fr|en> <fichier.png> [editor|complete|about|colors] » : rend la fenêtre (sans service) dans un PNG.
    // « --preview-about <thème> <langue> <fichier.png> » : raccourci pour la fenêtre À propos.
    // Thème personnalisé : « custom[:#accent][:dark|light][:#teinte] » (ex. « custom:#0090FF:dark:#C7E6E8 ») ;
    // fenêtre « Couleurs » : mot « colors ». Rien n'est enregistré dans les préférences.
    private void RunPreview(IClassicDesktopStyleApplicationLifetime desktop, string[] a)
    {
        string themeArg = a.Length > 0 ? a[0] : "pink";
        var theme = Enum.TryParse<AppTheme>(themeArg.Split(':')[0], true, out var t) ? t : AppTheme.Pink;
        if (theme == AppTheme.Custom)
        {
            var hexes = new List<string>();
            foreach (var part in themeArg.Split(':').Skip(1))
            {
                if (part.Equals("dark", StringComparison.OrdinalIgnoreCase)) Settings.CustomDarkBase = true;
                else if (part.Equals("light", StringComparison.OrdinalIgnoreCase)) Settings.CustomDarkBase = false;
                else hexes.Add(part);
            }
            if (hexes.Count > 0) Settings.CustomAccent = hexes[0];
            Settings.CustomTint = hexes.Count > 1 ? hexes[1] : null;
        }
        Tr.I.Language = Loc.Parse(a.Length > 1 ? a[1] : "fr");
        string output = a.Length > 2 ? a[2] : "preview.png";
        bool editor = a.Contains("editor");
        Settings.Theme = theme;
        Palettes.Apply(this, Settings);
        Updates.SetPreview(new Version(1, 3, 0));   // pastille « Mise à jour » factice, aucun accès réseau

        Window window =
            a.Contains("colors") ? new CustomThemeWindow(this)
            : a.Contains("about") ? new AboutWindow(Updates)
            : a.Contains("complete") ? new CompleteConnectionWindow(PreviewData.ViewModel(),
                new FortiVpnClient.Core.Profiles.VpnProfile { Name = "Client Ouest (importé)", Server = "203.0.113.42" },
                new FortiVpnClient.Core.Profiles.MissingSecrets(true, true, true))
            : editor ? new ProfileEditorWindow(null, null)
            : new MainWindow(PreviewData.ViewModel(), this);
        window.Opened += async (_, _) =>
        {
            await Task.Delay(800);
            var size = new PixelSize((int)window.Bounds.Width, (int)window.Bounds.Height);
            using var bitmap = new RenderTargetBitmap(size);
            bitmap.Render(window);
            bitmap.Save(output);
            desktop.Shutdown();
        };
        window.Show();
    }
}

public static class AppInfo
{
    public const string DisplayName = "FortiVpnClient";
}
