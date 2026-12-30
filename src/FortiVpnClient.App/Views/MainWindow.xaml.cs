using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.Settings;
using FortiVpnClient.App.ViewModels;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Diagnostics;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Theming;

namespace FortiVpnClient.App.Views;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm;
    private readonly App _app;
    private bool _syncingSelection;
    private Themes.Confetti? _confetti;

    public MainWindow(MainViewModel vm, App app)
    {
        _vm = vm;
        _app = app;
        InitializeComponent();
        Title = AppInfo.DisplayName;
        AppName.Text = AppInfo.DisplayName;

        LogList.ItemsSource = _vm.Log;
        ProfileList.ItemsSource = _vm.Profiles;
        _vm.PropertyChanged += Vm_PropertyChanged;

        _vm.ReloadProfiles();
        SyncSelection();
        UpdateState();
        UpdateSettingsButtons();

        // Changement de langue : les textes calculés en code sont mis à jour (les autres sont liés)
        Tr.I.PropertyChanged += (_, _) => { UpdateState(); RefreshUpdatePill(); RefreshCarnival(); };
        _app.ThemeChanged += OnThemeChanged;

        // Pastille « Mise à jour » dans la barre latérale
        _app.Updates.Changed += RefreshUpdatePill;
        RefreshUpdatePill();

        if (_vm.Profiles.Count == 0)
            _vm.AddLog(Tr.T("NoProfileYet"));

        // Flocons de Noël : seulement en décembre, repartent tout seuls le 1er janvier.
        // (Le Canvas garde l'animation en vie via ses abonnements d'événements.)
        if (Themes.SnowFall.InSeason)
            _ = new Themes.SnowFall(SnowLayer);

        // Carnaval : bouton + confettis (démarre tout seul si la fenêtre s'ouvre en saison).
        _confetti = new Themes.Confetti(CarnivalLayer);
        RefreshCarnival();
    }

    // ---------------------------------------------------------------- carnaval

    // Met à jour le bouton carnaval et les confettis selon la saison et le réglage de l'utilisateur.
    // Le bouton n'apparaît qu'en saison, ou quand le carnaval a été forcé (pour pouvoir le recouper).
    private void RefreshCarnival()
    {
        var now = DateTime.Now;
        bool active = _app.Settings.CarnivalActive(now);
        bool show = Core.Theming.CarnivalSeason.IsActive(now) || _app.Settings.Carnival == CarnivalMode.On;

        CarnivalButton.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        CarnivalButtonText.Text = Tr.T(active ? "CarnivalOff" : "CarnivalOn");

        if (active) _confetti?.Start();
        else _confetti?.Stop();
    }

    // Bascule le mode carnaval : On -> Off (ou l'inverse), réapplique le thème (recolore l'accent), rafraîchit.
    private void Carnival_Click(object sender, RoutedEventArgs e)
    {
        _app.Settings.Carnival = _app.Settings.CarnivalActive(DateTime.Now) ? CarnivalMode.Off : CarnivalMode.On;
        _app.Settings.Save();
        _app.ApplyTheme(_app.Settings.Theme);   // réapplique la palette, surcouche carnaval comprise
        RefreshCarnival();
    }

    // ---------------------------------------------------------------- thème et langue

    private void ThemePink_Click(object sender, RoutedEventArgs e) => ChangeTheme(AppTheme.Pink);
    private void ThemeDark_Click(object sender, RoutedEventArgs e) => ChangeTheme(AppTheme.Dark);
    private void ThemeLight_Click(object sender, RoutedEventArgs e) => ChangeTheme(AppTheme.Light);
    private void ThemeMadras_Click(object sender, RoutedEventArgs e) => ChangeTheme(AppTheme.Madras);
    private void LangFr_Click(object sender, RoutedEventArgs e) => ChangeLanguage(UiLanguage.Fr);
    private void LangEn_Click(object sender, RoutedEventArgs e) => ChangeLanguage(UiLanguage.En);

    // Personnalisé : fenêtre « Couleurs », avec aperçu en direct (Annuler rétablit le thème précédent)
    private void ThemeCustom_Click(object sender, RoutedEventArgs e) =>
        new CustomThemeWindow(_app) { Owner = this }.ShowDialog();

    private void ChangeTheme(AppTheme theme) => _app.ApplyTheme(theme);

    // Toute application d'un thème (boutons, aperçu de la fenêtre « Couleurs ») : couleurs posées en code
    private void OnThemeChanged()
    {
        UpdateState();
        UpdateSettingsButtons();
    }

    private void ChangeLanguage(UiLanguage language)
    {
        _app.ApplyLanguage(language);
        UpdateSettingsButtons();
    }

    // Pastille du thème actif entourée ; langue active en surbrillance
    private void UpdateSettingsButtons()
    {
        var active = Res("Rose");
        ThemePinkButton.BorderBrush = _app.Settings.Theme == AppTheme.Pink ? active : Brushes.Transparent;
        ThemeDarkButton.BorderBrush = _app.Settings.Theme == AppTheme.Dark ? active : Brushes.Transparent;
        ThemeLightButton.BorderBrush = _app.Settings.Theme == AppTheme.Light ? active : Brushes.Transparent;
        ThemeMadrasButton.BorderBrush = _app.Settings.Theme == AppTheme.Madras ? active : Brushes.Transparent;
        ThemeCustomButton.BorderBrush = _app.Settings.Theme == AppTheme.Custom ? active : Brushes.Transparent;

        // Le Madras n'est proposé que pendant la saison du carnaval (Épiphanie → mercredi des Cendres),
        // déterminée par la date : hors saison, la pastille disparaît et le fond à carreaux ne s'affiche pas.
        bool madrasSeason = CarnivalSeason.IsActive(DateTime.Now);
        ThemeMadrasButton.Visibility = madrasSeason ? Visibility.Visible : Visibility.Collapsed;
        MadrasLayer.Visibility = _app.Settings.Theme == AppTheme.Madras && madrasSeason ? Visibility.Visible : Visibility.Collapsed;

        bool en = Tr.I.Language == UiLanguage.En;
        LangFrButton.Background = en ? Brushes.Transparent : Res("Rose");
        LangFrButton.Foreground = en ? Res("InkSoft") : Res("OnAccent");
        LangEnButton.Background = en ? Res("Rose") : Brushes.Transparent;
        LangEnButton.Foreground = en ? Res("OnAccent") : Res("InkSoft");
    }

    // ---------------------------------------------------------------- à propos et mises à jour

    private void RefreshUpdatePill()
    {
        var available = _app.Updates.Available;
        UpdatePill.Visibility = available is null ? Visibility.Collapsed : Visibility.Visible;
        if (available is not null)
            UpdatePillText.Text = Tr.F("UpdatePill", available.Latest.ToString(3));
        UpdatePill.ToolTip = Tr.T(_app.CanInstallUpdates ? "UpdatePillInstallTip" : "UpdatePillTip");
    }

    private void About_Click(object sender, RoutedEventArgs e) =>
        new AboutWindow(_app.Updates, _app.CanInstallUpdates ? owner => _app.OfferUpdate(owner) : null) { Owner = this }.ShowDialog();

    // Version portable : proposition d'installation directe ; version installée : fenêtre À propos
    private void UpdatePill_Click(object sender, RoutedEventArgs e)
    {
        if (_app.CanInstallUpdates) _app.OfferUpdate(this);
        else About_Click(sender, e);
    }

    private void Vm_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.SelectedProfile))
            SyncSelection();
        UpdateState();
    }

    private void SyncSelection()
    {
        _syncingSelection = true;
        ProfileList.SelectedItem = _vm.Profiles.FirstOrDefault(e => e.Id == _vm.SelectedProfile?.Id);
        _syncingSelection = false;
    }

    private Brush Res(string key) => (Brush)FindResource(key);

    private void UpdateProblem()
    {
        var p = _vm.Problem;
        if (p is null)
        {
            ProblemPanel.Visibility = Visibility.Collapsed;
            return;
        }
        bool error = _vm.ProblemIsError;
        ProblemPanel.Background = Res(error ? "ErrorBack" : "WarnBack");
        ProblemPanel.BorderBrush = Res(error ? "ErrorBorder" : "WarnBorder");
        ProblemIcon.Text = error ? "" : "";        // erreur / avertissement
        ProblemIcon.Foreground = Res(error ? "ErrorBorder" : "WarnBorder");
        ProblemTitle.Text = Loc.T($"{p.StageLabel} : {p.Cause}", $"{p.StageLabel}: {p.Cause}");
        ProblemAdvice.Text = Tr.F("ToDo", p.Advice);
        TrustServerButton.Visibility = _vm.ServerChanged ? Visibility.Visible : Visibility.Collapsed;
        ProblemPanel.Visibility = Visibility.Visible;
    }

    private void UpdateState()
    {
        UpdateProblem();
        // Carte d'état : la connexion sélectionnée (d'autres peuvent être actives en même temps)
        bool connected = _vm.IsConnected;
        bool selectedBusy = _vm.IsConnecting;
        bool busy = selectedBusy || (_vm.IsTestRunning && !connected);
        int others = _vm.ActiveSessions.Count(s => s.ProfileId != _vm.SelectedProfile?.Id);
        string othersText = others > 0 ? Tr.F("OthersActive", others) : "";

        // Voyant et textes
        var stateBrush = Res(connected ? "StateOn" : busy ? "StateBusy" : "StateOff");
        StateDot.Fill = stateBrush;
        StateHalo.Fill = stateBrush;
        StateIcon.Text = connected ? "" : busy ? "" : "";   // cadenas fermé / synchro / ouvert

        if (!_vm.ServiceAvailable)
        {
            StateTitle.Text = Tr.T("ServiceDown");
            StateSubtitle.Text = Tr.T("SubServiceDown");
        }
        else if (connected)
        {
            StateTitle.Text = Tr.T("Connected");
            StateSubtitle.Text = Tr.F(_vm.IsFullTunnel ? "SubConnectedFull" : "SubConnected", _vm.SelectedProfile?.Name) + othersText;
        }
        else if (selectedBusy)
        {
            StateTitle.Text = Tr.T("Connecting");
            StateSubtitle.Text = _vm.Status;
        }
        else if (_vm.IsTestRunning)
        {
            StateTitle.Text = Tr.T("TestRunning");
            StateSubtitle.Text = Tr.T("SubTest");
        }
        else
        {
            StateTitle.Text = Tr.T("Disconnected");
            StateSubtitle.Text = (_vm.HasSelection
                ? Tr.F("SubReady", _vm.SelectedProfile!.Name)
                : Tr.T("SubNoProfile")) + othersText;
        }

        // Bouton de la connexion sélectionnée : se connecter / se déconnecter
        ToggleButton.Style = (Style)FindResource(connected ? "SecondaryButton" : "PrimaryButton");
        ToggleButton.Padding = new Thickness(28, 11, 28, 11);
        ToggleButton.FontSize = 15;
        ToggleIcon.Text = connected ? "" : "";                     // fermer / alimentation
        ToggleText.Text = Tr.T(connected ? "Disconnect" : busy ? "Wait" : "Connect");
        ToggleButton.IsEnabled = connected || _vm.CanConnectSelected;

        // Statistiques en direct
        StatsPanel.Visibility = connected ? Visibility.Visible : Visibility.Collapsed;
        if (connected)
        {
            var since = _vm.ConnectedSince ?? DateTime.Now;
            StatDuration.Text = (DateTime.Now - since).ToString(@"hh\:mm\:ss");
            StatSent.Text = FormatBytes(_vm.BytesSent);
            StatReceived.Text = FormatBytes(_vm.BytesReceived);
            StatIp.Text = _vm.AssignedIp ?? "-";
        }

        // Tests : uniquement quand aucune connexion n'est active
        TestTunButton.IsEnabled = _vm.CanTest;
        TestIkeButton.IsEnabled = _vm.CanTest && _vm.HasSelection;

        // Liste toujours utilisable ; une connexion active ne se modifie ni ne se supprime
        bool selectedActive = connected || selectedBusy;
        EditButton.IsEnabled = _vm.HasSelection && !selectedActive;
        DeleteButton.IsEnabled = _vm.HasSelection && !selectedActive;
        EmptyHint.Visibility = _vm.Profiles.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private static string FormatBytes(long b) => b switch
    {
        < 1024 => $"{b} o",
        < 1024 * 1024 => $"{b / 1024.0:0.#} Ko",
        < 1024L * 1024 * 1024 => $"{b / (1024.0 * 1024):0.#} Mo",
        _ => $"{b / (1024.0 * 1024 * 1024):0.##} Go"
    };

    // ---------------------------------------------------------------- profils

    private void ProfileList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_syncingSelection)
            _vm.SelectedProfile = (ProfileList.SelectedItem as ProfileEntry)?.Profile;
    }

    private void ProfileList_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (_vm.HasSelection && !_vm.IsConnected && !_vm.IsConnecting)
            OpenEditor(_vm.SelectedProfile);
    }

    private void Import_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = Tr.T("ImportPickTitle"),
            // FortiClient (.conf) et export maison (.fvpn), « Tous les fichiers » en repli si l'extension est masquée
            Filter = Core.Localization.Loc.T("Connexions (FortiClient ou FortiVpnClient)", "Connections (FortiClient or FortiVpnClient)")
                     + " (*.conf, *.xml, *.fvpn)|*.conf;*.xml;*.conf.*;*.fvpn|"
                     + Core.Localization.Loc.T("Tous les fichiers", "All files") + " (*.*)|*.*",
            // Vrai dossier Téléchargements de l'utilisateur, même si l'appli tourne sous un autre compte admin
            InitialDirectory = _app.UserDownloads ?? "",
            CheckFileExists = true
        };
        if (dialog.ShowDialog(this) != true) return;

        // Un fichier .fvpn (export maison, chiffré) est reconnu à son contenu, quelle que soit l'extension
        byte[] bytes;
        try { bytes = System.IO.File.ReadAllBytes(dialog.FileName); }
        catch (Exception ex)
        {
            MessageBox.Show(this, Tr.F("ImportFailed", ex.Message), Tr.T("ImportTitle"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (LooksLikeFvpn(bytes)) { ImportFvpn(bytes); return; }

        Core.Profiles.ImportResult result;
        try
        {
            string xml = System.Text.Encoding.UTF8.GetString(bytes);
            result = Core.Profiles.FortiClientImport.Parse(xml);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, Tr.F("ImportFailed", ex.Message), Tr.T("ImportTitle"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (result.Connections.Count == 0)
        {
            MessageBox.Show(this, Tr.T("ImportNone"), Tr.T("ImportTitle"), MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        string message = Tr.F("ImportSummary", result.Connections.Count);
        if (result.Skipped.Count > 0)
            message += "\n\n" + Tr.F("ImportSkipped", result.Skipped.Count, string.Join(", ", result.Skipped));
        if (MessageBox.Show(this, message, Tr.T("ImportTitle"), MessageBoxButton.OKCancel, MessageBoxImage.Question, MessageBoxResult.OK) != MessageBoxResult.OK)
            return;

        var (imported, errors) = _vm.Import(result.Connections.Select(c => c.Profile));
        _vm.AddLog(errors.Count == 0 ? Tr.F("ImportDone", imported) : Tr.F("ImportPartial", imported, errors.Count, string.Join(" ; ", errors)));
        int warned = result.Connections.Count(c => c.Warnings.Count > 0);
        if (warned > 0)
        {
            _vm.AddLog(Tr.F("ImportWarnings", warned));
            foreach (var c in result.Connections.Where(c => c.Warnings.Count > 0))
                foreach (var w in c.Warnings)
                    _vm.AddLog(Loc.T($"   • {c.Profile.Name} : {w}", $"   • {c.Profile.Name}: {w}"));
        }
    }

    // Reconnaît un fichier d'export maison à son en-tête « FVPNBK » (voir ProfileExchange)
    private static bool LooksLikeFvpn(byte[] bytes) =>
        bytes.Length >= 6 && bytes[0] == (byte)'F' && bytes[1] == (byte)'V' && bytes[2] == (byte)'P'
        && bytes[3] == (byte)'N' && bytes[4] == (byte)'B' && bytes[5] == (byte)'K';

    // Import d'un fichier .fvpn chiffré : demande le mot de passe, déchiffre, enregistre avec les secrets
    private void ImportFvpn(byte[] bytes)
    {
        var ask = new PassphraseWindow(confirmNew: false) { Owner = this };
        if (ask.ShowDialog() != true) return;

        IReadOnlyList<Core.Profiles.ExchangeItem> items;
        try
        {
            items = Core.Profiles.ProfileExchange.Import(bytes, ask.Passphrase);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, Tr.F("ImportFailed", ex.Message), Tr.T("ImportFvpnTitle"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var (imported, errors) = _vm.ImportBundle(items);   // efface les secrets
        _vm.AddLog(errors.Count == 0 ? Tr.F("ImportFvpnDone", imported) : Tr.F("ImportPartial", imported, errors.Count, string.Join(" ; ", errors)));
    }

    private void Export_Click(object sender, RoutedEventArgs e)
    {
        var profile = _vm.SelectedProfile;
        if (profile is null) { _vm.AddLog(Tr.T("PickProfile")); return; }

        // Refus clair si la connexion n'a pas ses secrets (rien à exporter d'utile)
        if (_vm.MissingParts(profile).Any)
        {
            MessageBox.Show(this, Tr.T("ExportNoSecrets"), Tr.T("ExportTitle"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var ask = new PassphraseWindow(confirmNew: true) { Owner = this };
        if (ask.ShowDialog() != true) return;

        var save = new Microsoft.Win32.SaveFileDialog
        {
            Title = Tr.T("ExportPickTitle"),
            Filter = Core.Localization.Loc.T("Export FortiVpnClient", "FortiVpnClient export") + " (*.fvpn)|*.fvpn",
            FileName = SafeFileName(profile.Name) + ".fvpn",
            InitialDirectory = _app.UserDownloads ?? "",
            AddExtension = true,
            DefaultExt = ".fvpn"
        };
        if (save.ShowDialog(this) != true) return;

        byte[]? file = _vm.BuildExport(profile, ask.Passphrase, out string? error);
        if (file is null) { MessageBox.Show(this, error, Tr.T("ExportTitle"), MessageBoxButton.OK, MessageBoxImage.Warning); return; }
        try
        {
            System.IO.File.WriteAllBytes(save.FileName, file);
            _vm.AddLog(Tr.F("ExportDone", profile.Name));
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, Tr.F("ExportFailed", ex.Message), Tr.T("ExportTitle"), MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    // Nom de fichier proposé, sans caractères interdits
    private static string SafeFileName(string name)
    {
        foreach (char c in System.IO.Path.GetInvalidFileNameChars()) name = name.Replace(c, '_');
        name = name.Trim();
        return name.Length == 0 ? "connexion" : name;
    }

    private void AddProfile_Click(object sender, RoutedEventArgs e) => OpenEditor(null);
    private void EditProfile_Click(object sender, RoutedEventArgs e) => OpenEditor(_vm.SelectedProfile);

    private void OpenEditor(VpnProfile? existing)
    {
        var editor = new ProfileEditorWindow(existing) { Owner = this };
        if (editor.ShowDialog() != true || editor.Result is null)
            return;

        _vm.AddLog(Tr.F(existing is null ? "ProfileCreated" : "ProfileEdited", editor.Result.Name));
        if (editor.ImportedLegacySecrets)
            _vm.AddLog(Tr.T("LegacyImported"));

        _vm.ReloadProfiles(editor.Result.Id);
    }

    private void DeleteProfile_Click(object sender, RoutedEventArgs e)
    {
        var p = _vm.SelectedProfile;
        if (p is null) return;

        var answer = MessageBox.Show(this, Tr.F("DeleteConfirm", p.Name), Tr.T("DeleteTitle"),
            MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (answer == MessageBoxResult.Yes)
            _vm.DeleteSelectedProfile();
    }

    // FortiGate différent de celui enregistré : confirmation explicite avant d'oublier l'empreinte
    private async void TrustServer_Click(object sender, RoutedEventArgs e)
    {
        var p = _vm.SelectedProfile;
        if (p is null || !_vm.ServerChanged) return;

        var answer = MessageBox.Show(this, Tr.T("TrustServerConfirm"), Tr.T("TrustServer"),
            MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (answer == MessageBoxResult.Yes)
            await _vm.TrustServerAsync(p.Id);
    }

    // ---------------------------------------------------------------- connexion

    private void Status_Click(object sender, RoutedEventArgs e) => _vm.LogStatus();
    private async void Toggle_Click(object sender, RoutedEventArgs e)
    {
        if (_vm.IsConnected || _vm.IsConnecting) { await _vm.DisconnectAsync(); return; }

        // Connexion : si des informations manquent (connexion importée), les demander d'abord
        var profile = _vm.SelectedProfile;
        if (profile is not null)
        {
            var missing = _vm.MissingParts(profile);
            if (missing.Any)
            {
                var dialog = new CompleteConnectionWindow(_vm, profile, missing) { Owner = this };
                if (dialog.ShowDialog() != true || !dialog.Completed) return;   // annulé
            }
        }
        await _vm.ConnectAsync();
    }

    private void ClearLog_Click(object sender, RoutedEventArgs e) => _vm.Log.Clear();

    // La croix masque la fenêtre : l'application reste près de l'horloge (Quitter : menu de l'icône)
    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_app.IsQuitting)
        {
            e.Cancel = true;
            Hide();
            _app.OnWindowHidden();
            return;
        }
        base.OnClosing(e);
    }

    // ---------------------------------------------------------------- diagnostics

    private async void TestIke_Click(object sender, RoutedEventArgs e) => await _vm.TestIkeAsync();

    private async void TestTun_Click(object sender, RoutedEventArgs e) => await _vm.TestTunAsync();
}
