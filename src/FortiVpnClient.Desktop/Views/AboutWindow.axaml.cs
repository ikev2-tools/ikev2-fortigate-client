using System.ComponentModel;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.Updates;
using FortiVpnClient.Core.Updates;
using FortiVpnClient.Desktop.Themes;

namespace FortiVpnClient.Desktop.Views;

// Fenêtre « À propos » : version, licence, lien du projet et état des mises à jour.
// « Télécharger » ouvre seulement la page de la publication dans le navigateur : rien n'est installé automatiquement.
public partial class AboutWindow : Window
{
    private readonly UpdateMonitor _updates;
    private bool _loading;

    // Constructeur requis par le concepteur XAML
    public AboutWindow() : this(((App)Avalonia.Application.Current!).Updates) { }

    public AboutWindow(UpdateMonitor updates)
    {
        _updates = updates;
        InitializeComponent();
        AppName.Text = AppInfo.DisplayName;
        RepoText.Text = UpdateChecker.RepoUrl;
        _loading = true;
        AutoCheckBox.IsChecked = _updates.AutoCheck;
        _loading = false;

        _updates.Changed += Refresh;
        Tr.I.PropertyChanged += OnLanguageChanged;
        ActualThemeVariantChanged += (_, _) => Refresh();
        Refresh();

        // Pas encore vérifié (vérification automatique coupée ou pas encore faite) : on vérifie à l'ouverture
        if (_updates.State is UpdateState.Unknown)
            Opened += async (_, _) => await _updates.CheckNowAsync();
    }

    private void OnLanguageChanged(object? sender, PropertyChangedEventArgs e) => Refresh();

    private void Refresh()
    {
        Title = Tr.T("About");
        VersionText.Text = Tr.F("AboutVersion", UpdateMonitor.CurrentVersionText);
        var state = _updates.State;
        StatusText.Text = state == UpdateState.Unknown ? Tr.T("UpdateChecking") : _updates.StatusText;
        (StatusIcon.Data, StatusIcon.Stroke) = state switch
        {
            UpdateState.UpToDate => (Icons.Check, Res("StateOn")),
            UpdateState.Available => (Icons.ArrowUp, Res("Rose")),
            UpdateState.Failed => (Icons.Warning, Res("WarnBorder")),
            _ => (Icons.Sync, Res("InkSoft"))   // vérification en cours
        };
        DownloadButton.IsVisible = state == UpdateState.Available;
        CheckNowButton.IsEnabled = state != UpdateState.Checking;
    }

    private IBrush Res(string key) =>
        Avalonia.Application.Current!.Resources.TryGetResource(key, ActualThemeVariant, out var v) && v is IBrush b ? b : Brushes.Gray;

    private void Repo_Click(object? sender, RoutedEventArgs e) => _updates.OpenRepository();
    private void Download_Click(object? sender, RoutedEventArgs e) => _updates.OpenReleasePage();
    private async void CheckNow_Click(object? sender, RoutedEventArgs e) => await _updates.CheckNowAsync();
    private void Close_Click(object? sender, RoutedEventArgs e) => Close();

    private void AutoCheck_Changed(object? sender, RoutedEventArgs e)
    {
        if (!_loading) _updates.AutoCheck = AutoCheckBox.IsChecked == true;
    }

    protected override void OnClosed(EventArgs e)
    {
        _updates.Changed -= Refresh;
        Tr.I.PropertyChanged -= OnLanguageChanged;
        base.OnClosed(e);
    }
}
