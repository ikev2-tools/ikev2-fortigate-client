using System.ComponentModel;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.Settings;
using FortiVpnClient.App.ViewModels;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Theming;
using FortiVpnClient.Desktop.Themes;
using FortiVpnClient.Desktop.ViewModels;

namespace FortiVpnClient.Desktop.Views;

public partial class MainWindow : Window
{
    private readonly DesktopViewModel _vm;
    private readonly App _app;
    private bool _syncingSelection;
    private Themes.Confetti? _confetti;

    // Constructeur requis par le concepteur XAML
    public MainWindow() : this(new DesktopViewModel(preview: true), (App)Avalonia.Application.Current!) { }

    public MainWindow(DesktopViewModel vm, App app)
    {
        _vm = vm;
        _app = app;
        InitializeComponent();
        Title = AppInfo.DisplayName;
        AppName.Text = AppInfo.DisplayName;

        LogList.ItemsSource = _vm.Log;
        ProfileList.ItemsSource = _vm.Profiles;
        _vm.PropertyChanged += Vm_PropertyChanged;
        _vm.ProfilesChanged += () => { SyncSelection(); UpdateState(); };

        _vm.ReloadProfiles();
        SyncSelection();
        UpdateState();
        UpdateSettingsButtons();
        RefreshCarnival();
        Tr.I.PropertyChanged += (_, _) => { UpdateState(); RefreshUpdatePill(); RefreshCarnival(); };
        ActualThemeVariantChanged += (_, _) => UpdateState();
        _app.ThemeChanged += OnThemeChanged;

        // Pastille « Mise à jour » dans la barre latérale
        _app.Updates.Changed += RefreshUpdatePill;
        RefreshUpdatePill();

        // Flocons de Noël : seulement en décembre, repartent tout seuls le 1er janvier.
        // (Le Canvas garde l'animation en vie via ses abonnements d'événements.)
        if (Themes.SnowFall.InSeason)
            _ = new Themes.SnowFall(SnowLayer);
    }

    // ---------------------------------------------------------------- à propos et mises à jour

    private void RefreshUpdatePill()
    {
        var available = _app.Updates.Available;
        UpdatePill.IsVisible = available is not null;
        if (available is not null)
            UpdatePillText.Text = Tr.F("UpdatePill", available.Latest.ToString(3));
    }

    private async void About_Click(object? sender, RoutedEventArgs e) =>
        await new AboutWindow(_app.Updates).ShowDialog(this);

    // ---------------------------------------------------------------- thème et langue

    private void ThemePink_Click(object? sender, RoutedEventArgs e) => ChangeTheme(AppTheme.Pink);
    private void ThemeDark_Click(object? sender, RoutedEventArgs e) => ChangeTheme(AppTheme.Dark);
    private void ThemeLight_Click(object? sender, RoutedEventArgs e) => ChangeTheme(AppTheme.Light);
    private void ThemeMadras_Click(object? sender, RoutedEventArgs e) => ChangeTheme(AppTheme.Madras);
    private void LangFr_Click(object? sender, RoutedEventArgs e) => ChangeLanguage(UiLanguage.Fr);
    private void LangEn_Click(object? sender, RoutedEventArgs e) => ChangeLanguage(UiLanguage.En);

    // Personnalisé : fenêtre « Couleurs », avec aperçu en direct (Annuler rétablit le thème précédent)
    private async void ThemeCustom_Click(object? sender, RoutedEventArgs e) =>
        await new CustomThemeWindow(_app).ShowDialog(this);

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

    private void UpdateSettingsButtons()
    {
        ThemePinkButton.Classes.Set("on", _app.Settings.Theme == AppTheme.Pink);
        ThemeDarkButton.Classes.Set("on", _app.Settings.Theme == AppTheme.Dark);
        ThemeLightButton.Classes.Set("on", _app.Settings.Theme == AppTheme.Light);
        ThemeMadrasButton.Classes.Set("on", _app.Settings.Theme == AppTheme.Madras);
        ThemeCustomButton.Classes.Set("on", _app.Settings.Theme == AppTheme.Custom);
        // Le Madras n'est proposé que pendant la saison du carnaval (Épiphanie → mercredi des Cendres),
        // déterminée par la date : hors saison, la pastille disparaît et le fond à carreaux ne s'affiche pas.
        bool madrasSeason = CarnivalSeason.IsActive(DateTime.Now);
        ThemeMadrasButton.IsVisible = madrasSeason;
        MadrasLayer.IsVisible = _app.Settings.Theme == AppTheme.Madras && madrasSeason;
        bool en = Tr.I.Language == UiLanguage.En;
        LangFrButton.Classes.Set("on", !en);
        LangEnButton.Classes.Set("on", en);
    }

    // ---------------------------------------------------------------- carnaval

    // Bouton visible en saison (Épiphanie → mercredi des Cendres) ou s'il a été activé à la main.
    // Son libellé suit l'état courant (activer / désactiver) et la langue ; les confettis suivent l'état.
    private void RefreshCarnival()
    {
        bool active = _app.Settings.CarnivalActive(DateTime.Now);
        CarnivalButton.IsVisible = CarnivalSeason.IsActive(DateTime.Now) || _app.Settings.Carnival == CarnivalMode.On;
        CarnivalButton.Content = Tr.T(active ? "CarnivalOff" : "CarnivalOn");

        _confetti ??= new Themes.Confetti(CarnivalLayer);
        if (active) _confetti.Start();
        else _confetti.Stop();
    }

    // Bascule manuelle : inverse l'état courant, enregistre, réapplique le thème (couleurs du carnaval)
    private void Carnival_Click(object? sender, RoutedEventArgs e)
    {
        _app.Settings.Carnival = _app.Settings.CarnivalActive(DateTime.Now) ? CarnivalMode.Off : CarnivalMode.On;
        _app.Settings.Save();
        _app.ApplyTheme(_app.Settings.Theme);
        RefreshCarnival();
    }

    // ---------------------------------------------------------------- état

    private void Vm_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(DesktopViewModel.SelectedProfile))
            SyncSelection();
        UpdateState();
    }

    private void SyncSelection()
    {
        _syncingSelection = true;
        ProfileList.SelectedItem = _vm.Profiles.FirstOrDefault(p => p.Id == _vm.SelectedProfile?.Id);
        _syncingSelection = false;
    }

    private IBrush Res(string key) =>
        _app.Resources.TryGetResource(key, ActualThemeVariant, out var v) && v is IBrush b ? b : Brushes.Gray;

    private void UpdateProblem()
    {
        var p = _vm.Problem;
        if (p is null)
        {
            ProblemPanel.IsVisible = false;
            return;
        }
        bool error = _vm.ProblemIsError;
        ProblemPanel.Background = Res(error ? "ErrorBack" : "WarnBack");
        ProblemPanel.BorderBrush = Res(error ? "ErrorBorder" : "WarnBorder");
        ProblemIcon.Data = error ? Icons.Error : Icons.Warning;
        ProblemIcon.Stroke = Res(error ? "ErrorBorder" : "WarnBorder");
        ProblemTitle.Text = Loc.T($"{p.StageLabel} : {p.Cause}", $"{p.StageLabel}: {p.Cause}");
        ProblemAdvice.Text = Tr.F("ToDo", p.Advice);
        TrustServerButton.IsVisible = _vm.ServerChanged;
        ProblemPanel.IsVisible = true;
    }

    private void UpdateState()
    {
        UpdateProblem();
        bool connected = _vm.IsConnected;
        bool selectedBusy = _vm.IsConnecting;
        bool busy = selectedBusy || (_vm.IsTestRunning && !connected);
        int others = _vm.ActiveSessions.Count(s => s.ProfileId != _vm.SelectedProfile?.Id);
        string othersText = others > 0 ? Tr.F("OthersActive", others) : "";

        var stateBrush = Res(connected ? "StateOn" : busy ? "StateBusy" : "StateOff");
        StateDot.Fill = stateBrush;
        StateHalo.Fill = stateBrush;
        StateIcon.Data = connected ? Icons.LockClosed : busy ? Icons.Sync : Icons.LockOpen;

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
            StateSubtitle.Text = (_vm.HasSelection ? Tr.F("SubReady", _vm.SelectedProfile!.Name) : Tr.T("SubNoProfile")) + othersText;
        }

        // Bouton de la connexion sélectionnée
        ToggleButton.Classes.Set("primary", !connected);
        ToggleButton.Classes.Set("secondary", connected);
        ToggleIcon.Data = connected ? Icons.Close : Icons.Power;
        ToggleText.Text = Tr.T(connected ? "Disconnect" : busy ? "Wait" : "Connect");
        ToggleButton.IsEnabled = connected || selectedBusy || _vm.CanConnectSelected;

        StatsPanel.IsVisible = connected;
        if (connected)
        {
            var since = _vm.ConnectedSince ?? DateTime.Now;
            StatDuration.Text = (DateTime.Now - since).ToString(@"hh\:mm\:ss");
            StatSent.Text = FormatBytes(_vm.BytesSent);
            StatReceived.Text = FormatBytes(_vm.BytesReceived);
            StatIp.Text = _vm.AssignedIp ?? "-";
        }

        TestTunButton.IsEnabled = _vm.CanTest;
        TestIkeButton.IsEnabled = _vm.CanTest && _vm.HasSelection;

        bool selectedActive = connected || selectedBusy;
        AddButton.IsEnabled = _vm.CanEditProfiles;
        ImportButton.IsEnabled = _vm.CanEditProfiles;
        // Connexion partagée que ce compte ne peut pas modifier (Linux) : root seulement, dit par l'infobulle
        bool readOnly = _vm.SelectedIsReadOnly;
        ExportButton.IsEnabled = _vm.CanEditProfiles && _vm.HasSelection && !readOnly;
        EditButton.IsEnabled = _vm.CanEditProfiles && _vm.HasSelection && !selectedActive && !readOnly;
        DeleteButton.IsEnabled = _vm.CanEditProfiles && _vm.HasSelection && !selectedActive && !readOnly;
        string? readOnlyTip = readOnly ? Tr.F("SharedReadOnlyTip", _vm.SelectedProfile!.Name) : null;
        foreach (var b in new[] { EditButton, DeleteButton })
        {
            ToolTip.SetTip(b, readOnlyTip);
            ToolTip.SetShowOnDisabled(b, readOnly);
        }
        // La raison du grisage, visible (pas seulement au survol) : l'utilisateur ne reste pas bloqué sans explication
        ReadOnlyNote.Text = readOnlyTip;
        ReadOnlyNote.IsVisible = readOnly;
        EmptyHint.IsVisible = _vm.Profiles.Count == 0;
    }

    private static string FormatBytes(long b) => b switch
    {
        < 1024 => $"{b} o",
        < 1024 * 1024 => $"{b / 1024.0:0.#} Ko",
        < 1024L * 1024 * 1024 => $"{b / (1024.0 * 1024):0.#} Mo",
        _ => $"{b / (1024.0 * 1024 * 1024):0.##} Go"
    };

    // ---------------------------------------------------------------- connexions

    private void ProfileList_SelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (!_syncingSelection && ProfileList.SelectedItem is ProfileEntry entry)
            _vm.SelectedProfile = entry.Profile;
    }

    private async void ProfileList_DoubleTapped(object? sender, TappedEventArgs e)
    {
        if (_vm.CanEditProfiles && _vm.HasSelection && !_vm.SelectedIsReadOnly && !_vm.IsConnected && !_vm.IsConnecting)
            await OpenEditorAsync(_vm.SelectedProfile);
    }

    private async void Import_Click(object? sender, RoutedEventArgs e)
    {
        if (!_vm.CanEditProfiles) { _vm.AddLog(Tr.T("ServiceDown")); return; }

        var downloads = await StorageProvider.TryGetWellKnownFolderAsync(Avalonia.Platform.Storage.WellKnownFolder.Downloads);
        var files = await StorageProvider.OpenFilePickerAsync(new Avalonia.Platform.Storage.FilePickerOpenOptions
        {
            Title = Tr.T("ImportPickTitle"),
            AllowMultiple = false,
            SuggestedStartLocation = downloads,
            FileTypeFilter = new[]
            {
                // *.CONF aussi (GTK distingue la casse) ; « Tous les fichiers » en repli
                new Avalonia.Platform.Storage.FilePickerFileType("FortiClient / FortiVpnClient (*.conf, *.xml, *.fvpn)") { Patterns = new[] { "*.conf", "*.CONF", "*.xml", "*.XML", "*.fvpn", "*.FVPN" } },
                new Avalonia.Platform.Storage.FilePickerFileType(FortiVpnClient.Core.Localization.Loc.T("Tous les fichiers", "All files")) { Patterns = new[] { "*" } }
            }
        });
        var file = files.FirstOrDefault();
        if (file is null) return;

        byte[] bytes;
        try
        {
            await using var stream = await file.OpenReadAsync();
            using var ms = new MemoryStream();
            await stream.CopyToAsync(ms);
            bytes = ms.ToArray();
        }
        catch (Exception ex)
        {
            await ConfirmDialog.AskAsync(this, Tr.T("ImportTitle"), Tr.F("ImportFailed", ex.Message));
            return;
        }

        // Un fichier .fvpn (export maison, chiffré) est reconnu à son contenu, quelle que soit l'extension
        if (LooksLikeFvpn(bytes)) { await ImportFvpnAsync(bytes); return; }

        FortiVpnClient.Core.Profiles.ImportResult result;
        try
        {
            string xml = System.Text.Encoding.UTF8.GetString(bytes);
            result = FortiVpnClient.Core.Profiles.FortiClientImport.Parse(xml);
        }
        catch (Exception ex)
        {
            await ConfirmDialog.AskAsync(this, Tr.T("ImportTitle"), Tr.F("ImportFailed", ex.Message));
            return;
        }

        if (result.Connections.Count == 0)
        {
            await ConfirmDialog.AskAsync(this, Tr.T("ImportTitle"), Tr.T("ImportNone"));
            return;
        }

        string message = Tr.F("ImportSummary", result.Connections.Count);
        if (result.Skipped.Count > 0)
            message += "\n\n" + Tr.F("ImportSkipped", result.Skipped.Count, string.Join(", ", result.Skipped));
        if (!await ConfirmDialog.AskAsync(this, Tr.T("ImportTitle"), message))
            return;

        var (imported, errors) = await _vm.ImportAsync(result.Connections.Select(c => c.Profile));
        if (errors.Count == 0)
            _vm.AddLog(Tr.F("ImportDone", imported));
        else
            _vm.AddLog(Tr.F("ImportPartial", imported, errors.Count, string.Join(" ; ", errors)));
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
    private static bool LooksLikeFvpn(byte[] b) =>
        b.Length >= 6 && b[0] == (byte)'F' && b[1] == (byte)'V' && b[2] == (byte)'P'
        && b[3] == (byte)'N' && b[4] == (byte)'B' && b[5] == (byte)'K';

    private async Task ImportFvpnAsync(byte[] bytes)
    {
        var ask = new PassphraseWindow(confirmNew: false);
        if (!await ask.ShowDialog<bool>(this)) return;

        var (imported, errors) = await _vm.ImportBundleAsync(bytes, ask.Passphrase);
        if (imported == 0 && errors.Count > 0)
        {
            await ConfirmDialog.AskAsync(this, Tr.T("ImportFvpnTitle"), Tr.F("ImportFailed", string.Join(" ; ", errors)));
            return;
        }
        _vm.AddLog(errors.Count == 0 ? Tr.F("ImportFvpnDone", imported) : Tr.F("ImportPartial", imported, errors.Count, string.Join(" ; ", errors)));
    }

    private async void Export_Click(object? sender, RoutedEventArgs e)
    {
        if (!_vm.CanEditProfiles) { _vm.AddLog(Tr.T("ServiceDown")); return; }
        var profile = _vm.SelectedProfile;
        if (profile is null) { _vm.AddLog(Tr.T("PickProfile")); return; }
        if (_vm.MissingParts(profile).Any)
        {
            await ConfirmDialog.AskAsync(this, Tr.T("ExportTitle"), Tr.T("ExportNoSecrets"));
            return;
        }

        var ask = new PassphraseWindow(confirmNew: true);
        if (!await ask.ShowDialog<bool>(this)) return;

        var (fileBytes, errors) = await _vm.ExportAsync(profile, ask.Passphrase);
        if (fileBytes is null)
        {
            await ConfirmDialog.AskAsync(this, Tr.T("ExportTitle"), errors is null ? Tr.T("ExportFailed") : string.Join(" ; ", errors));
            return;
        }

        var downloads = await StorageProvider.TryGetWellKnownFolderAsync(Avalonia.Platform.Storage.WellKnownFolder.Downloads);
        var target = await StorageProvider.SaveFilePickerAsync(new Avalonia.Platform.Storage.FilePickerSaveOptions
        {
            Title = Tr.T("ExportPickTitle"),
            SuggestedStartLocation = downloads,
            SuggestedFileName = SafeFileName(profile.Name) + ".fvpn",
            DefaultExtension = "fvpn",
            FileTypeChoices = new[]
            {
                new Avalonia.Platform.Storage.FilePickerFileType(FortiVpnClient.Core.Localization.Loc.T("Export FortiVpnClient", "FortiVpnClient export")) { Patterns = new[] { "*.fvpn" } }
            }
        });
        if (target is null) return;
        try
        {
            // Fichier local (cas habituel) : droits 600 sous Linux (réservé à ce compte), dès la création, et resserrés
            // si le fichier existait (écrasement confirmé dans la fenêtre). Sinon (portail) : flux fourni par Avalonia.
            if (!OperatingSystem.IsWindows() && Avalonia.Platform.Storage.StorageProviderExtensions.TryGetLocalPath(target) is { } localPath)
            {
                const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Share = FileShare.None, UnixCreateMode = ownerOnly };
                await using var file = new FileStream(localPath, options);
                File.SetUnixFileMode(file.SafeFileHandle, ownerOnly);
                await file.WriteAsync(fileBytes);
            }
            else
            {
                await using var stream = await target.OpenWriteAsync();
                await stream.WriteAsync(fileBytes);
            }
            _vm.AddLog(Tr.F("ExportDone", profile.Name));
        }
        catch (Exception ex)
        {
            await ConfirmDialog.AskAsync(this, Tr.T("ExportTitle"), Tr.F("ExportFailed", ex.Message));
        }
    }

    private static string SafeFileName(string name)
    {
        foreach (char ch in Path.GetInvalidFileNameChars()) name = name.Replace(ch, '_');
        name = name.Trim();
        return name.Length == 0 ? "connexion" : name;
    }

    private async void AddProfile_Click(object? sender, RoutedEventArgs e) => await OpenEditorAsync(null);
    private async void EditProfile_Click(object? sender, RoutedEventArgs e) => await OpenEditorAsync(_vm.SelectedProfile);

    private async Task OpenEditorAsync(VpnProfile? existing)
    {
        var editor = new ProfileEditorWindow(existing, _vm);
        var saved = await editor.ShowDialog<VpnProfile?>(this);
        if (saved is not null)
            _vm.AddLog(Tr.F(existing is null ? "ProfileCreated" : "ProfileEdited", saved.Name));
    }

    private async void DeleteProfile_Click(object? sender, RoutedEventArgs e)
    {
        var p = _vm.SelectedProfile;
        if (p is null) return;
        string message = DesktopViewModel.ServerSideProfiles ? Tr.F("DeleteConfirmLinux", p.Name) : Tr.F("DeleteConfirm", p.Name);
        if (!await ConfirmDialog.AskAsync(this, Tr.T("DeleteTitle"), message))
            return;
        var errors = await _vm.DeleteProfileAsync(p.Id);
        _vm.AddLog(errors is null ? Tr.F("ProfileDeleted", p.Name) : Tr.F("DeleteFailed", string.Join(" ", errors)));
    }

    // FortiGate différent de celui enregistré : confirmation explicite avant d'oublier l'empreinte
    private async void TrustServer_Click(object? sender, RoutedEventArgs e)
    {
        var p = _vm.SelectedProfile;
        if (p is null || !_vm.ServerChanged) return;
        if (!await ConfirmDialog.AskAsync(this, Tr.T("TrustServer"), Tr.T("TrustServerConfirm")))
            return;
        await _vm.TrustServerAsync(p.Id);
    }

    // ---------------------------------------------------------------- commandes

    private void Status_Click(object? sender, RoutedEventArgs e) => _vm.LogStatus();

    private async void Toggle_Click(object? sender, RoutedEventArgs e)
    {
        if (_vm.IsConnected || _vm.IsConnecting) { await _vm.DisconnectAsync(); return; }

        // Connexion : si des informations manquent (connexion importée), les demander d'abord.
        // Connexion partagée que ce compte ne peut pas modifier (Linux) : pour cette connexion seulement.
        var profile = _vm.SelectedProfile;
        OneTimeSecrets? oneTime = null;
        if (profile is not null)
        {
            var missing = _vm.MissingParts(profile);
            if (missing.Any)
            {
                var dialog = new CompleteConnectionWindow(_vm, profile, missing, oneTime: _vm.IsReadOnly(profile));
                bool completed = await dialog.ShowDialog<bool>(this);
                if (!completed) return;
                oneTime = dialog.OneTime;
            }
        }
        await _vm.ConnectAsync(profile?.Id, oneTime);   // efface oneTime (la connexion choisie, même si la sélection a changé)
    }

    private void ClearLog_Click(object? sender, RoutedEventArgs e) => _vm.Log.Clear();
    private async void TestIke_Click(object? sender, RoutedEventArgs e) => await _vm.TestIkeAsync();
    private async void TestTun_Click(object? sender, RoutedEventArgs e) => await _vm.TestTunAsync();

    // La croix masque la fenêtre : l'application reste près de l'horloge (Quitter : menu de l'icône).
    // Les connexions, elles, sont tenues par le service.
    protected override void OnClosing(WindowClosingEventArgs e)
    {
        if (!_app.IsQuitting && e.CloseReason != WindowCloseReason.OSShutdown)
        {
            e.Cancel = true;
            Hide();
            return;
        }
        base.OnClosing(e);
    }
}
