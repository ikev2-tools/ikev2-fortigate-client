using System.Windows;
using System.Windows.Media;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.Updates;
using FortiVpnClient.Core.Updates;

namespace FortiVpnClient.App.Views;

// Fenêtre « À propos » : version, licence, lien du projet et état des mises à jour.
// « Télécharger » ouvre la page de la publication dans le navigateur. Version portable (install fourni) :
// « Installer » ouvre la proposition d'installation, qui demande confirmation avant tout téléchargement.
public partial class AboutWindow : Window
{
    private readonly UpdateMonitor _updates;
    private readonly Action<Window>? _install;

    public AboutWindow(UpdateMonitor updates, Action<Window>? install = null)
    {
        _updates = updates;
        _install = install;
        InitializeComponent();
        AppName.Text = AppInfo.DisplayName;
        RepoText.Text = UpdateChecker.RepoUrl;
        AutoCheckBox.IsChecked = _updates.AutoCheck;

        _updates.Changed += Refresh;
        Tr.I.PropertyChanged += OnLanguageChanged;
        Refresh();

        // Pas encore vérifié (vérification automatique coupée ou pas encore faite) : on vérifie à l'ouverture
        if (_updates.State is UpdateState.Unknown)
            Loaded += async (_, _) => await _updates.CheckNowAsync();
    }

    private void OnLanguageChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e) => Refresh();

    private void Refresh()
    {
        VersionText.Text = Tr.F("AboutVersion", UpdateMonitor.CurrentVersionText);
        var state = _updates.State;
        StatusText.Text = state == UpdateState.Unknown ? Tr.T("UpdateChecking") : _updates.StatusText;
        (StatusIcon.Text, StatusIcon.Foreground) = state switch
        {
            UpdateState.UpToDate => ("", Res("StateOn")),       // coche
            UpdateState.Available => ("", Res("Rose")),         // flèche vers le haut
            UpdateState.Failed => ("", Res("WarnBorder")),      // avertissement
            _ => ("", Res("InkSoft"))                           // vérification en cours
        };
        DownloadButton.Visibility = state == UpdateState.Available ? Visibility.Visible : Visibility.Collapsed;
        DownloadText.Text = Tr.T(_install is null ? "UpdateDownload" : "UpdateInstall");
        DownloadButton.ToolTip = Tr.T(_install is null ? "UpdateDownloadTip" : "UpdateInstallTip");
        CheckNowButton.IsEnabled = state != UpdateState.Checking;
    }

    private Brush Res(string key) => (Brush)FindResource(key);

    private void Repo_Click(object sender, RoutedEventArgs e) => _updates.OpenRepository();
    private void Download_Click(object sender, RoutedEventArgs e)
    {
        if (_install is not null) _install(this);
        else _updates.OpenReleasePage();
    }
    private async void CheckNow_Click(object sender, RoutedEventArgs e) => await _updates.CheckNowAsync();

    private void AutoCheck_Changed(object sender, RoutedEventArgs e) => _updates.AutoCheck = AutoCheckBox.IsChecked == true;

    protected override void OnClosed(EventArgs e)
    {
        _updates.Changed -= Refresh;
        Tr.I.PropertyChanged -= OnLanguageChanged;
        base.OnClosed(e);
    }
}
