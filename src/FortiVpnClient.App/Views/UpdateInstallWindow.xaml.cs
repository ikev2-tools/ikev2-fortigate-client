using System.ComponentModel;
using System.Globalization;
using System.Windows;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.Updates;
using FortiVpnClient.Core.Updates;

namespace FortiVpnClient.App.Views;

// Proposition d'installer une nouvelle version (version portable Windows uniquement) :
//  1. confirmation : « Installer » / « Plus tard », lien vers les nouveautés ;
//  2. téléchargement et vérifications (UpdateInstaller.PrepareAsync) avec progression et « Annuler » ;
//  3. remplacement des fichiers (plus annulable), puis déconnexion et redémarrage de l'application (App) ;
//  en cas d'échec : la raison, et un bouton pour ouvrir la page de la version à la place.
public partial class UpdateInstallWindow : Window
{
    private enum Phase { Confirm, Working, Installing, Failed }

    private readonly App _app;
    private readonly UpdateInfo _info;
    private Phase _phase = Phase.Confirm;
    private CancellationTokenSource? _cancel;
    private string? _error;

    public UpdateInstallWindow(App app, UpdateInfo info)
    {
        _app = app;
        _info = info;
        InitializeComponent();
        Tr.I.PropertyChanged += OnLanguageChanged;
        Refresh();
    }

    private string Version => _info.Latest.ToString(3);

    private void OnLanguageChanged(object? sender, PropertyChangedEventArgs e) => Refresh();

    private void Refresh()
    {
        HeaderText.Text = _phase == Phase.Failed ? Tr.T("UpdateInstallFailedTitle") : Tr.F("UpdateInstallTitle", Version);
        BodyText.Text = Tr.F("UpdateInstallText", Version, UpdateMonitor.CurrentVersionText);
        VpnText.Text = Tr.T(_app.HasActiveVpn ? "UpdateInstallVpnActive" : "UpdateInstallVpn");

        ConfirmPanel.Visibility = _phase == Phase.Confirm ? Visibility.Visible : Visibility.Collapsed;
        ProgressPanel.Visibility = _phase is Phase.Working or Phase.Installing ? Visibility.Visible : Visibility.Collapsed;
        ErrorPanel.Visibility = _phase == Phase.Failed ? Visibility.Visible : Visibility.Collapsed;
        if (_error is not null) ErrorText.Text = Tr.F("UpdateInstallFailed", _error);

        (SecondaryAction.Content, PrimaryAction.Content) = _phase switch
        {
            Phase.Confirm => (Tr.T("UpdateLater"), Tr.T("UpdateInstall")),
            Phase.Failed => (Tr.T("Close"), Tr.T("UpdateOpenPage")),
            _ => (Tr.T("Cancel"), "")
        };
        PrimaryAction.Visibility = _phase is Phase.Confirm or Phase.Failed ? Visibility.Visible : Visibility.Collapsed;
        SecondaryAction.IsEnabled = _phase != Phase.Installing && !(_cancel?.IsCancellationRequested ?? false);
    }

    private void ShowProgress(UpdateProgress p)
    {
        if (_phase != Phase.Working) return;
        switch (p.Stage)
        {
            case UpdateStage.Downloading when p.Total > 0:
                Progress.IsIndeterminate = false;
                Progress.Value = Math.Clamp((double)p.Done / p.Total, 0, 1);
                ProgressText.Text = Tr.F("UpdateDownloading", Mb(p.Done), Mb(p.Total));
                break;
            case UpdateStage.Verifying:
                Progress.IsIndeterminate = true;
                ProgressText.Text = Tr.T("UpdateVerifying");
                break;
            default:
                Progress.IsIndeterminate = true;
                ProgressText.Text = Tr.T("UpdateExtracting");
                break;
        }
    }

    private static string Mb(long bytes) => (bytes / (1024.0 * 1024)).ToString("0.0", CultureInfo.CurrentCulture);

    private async void Primary_Click(object sender, RoutedEventArgs e)
    {
        if (_phase == Phase.Failed)
        {
            UpdateChecker.OpenInBrowser(_info.Url);
            Close();
            return;
        }
        if (_phase == Phase.Confirm)
            await InstallAsync();
    }

    // « Plus tard », « Fermer » et « Annuler » (bouton IsCancel, Échap, croix) : voir OnClosing

    private void WhatsNew_Click(object sender, RoutedEventArgs e) => UpdateChecker.OpenInBrowser(_info.Url);

    private async Task InstallAsync()
    {
        string? appDir = _app.UpdateTargetDirectory;
        if (appDir is null)
        {
            Fail(Tr.T("UpdateUnexpectedLocation"));
            return;
        }

        _phase = Phase.Working;
        _cancel = new CancellationTokenSource();
        Progress.IsIndeterminate = true;
        ProgressText.Text = Tr.F("UpdateDownloading", Mb(0), "…");
        Refresh();

        PreparedUpdate? prepared = null;
        try
        {
            prepared = await UpdateInstaller.PrepareAsync(_info, new Progress<UpdateProgress>(ShowProgress), _cancel.Token);
            _cancel.Token.ThrowIfCancellationRequested();

            // Point de non-retour : remplacement des fichiers (rapide, avec retour arrière en cas d'échec)
            _phase = Phase.Installing;
            Progress.IsIndeterminate = true;
            ProgressText.Text = Tr.T("UpdateInstalling");
            Refresh();
            var ready = prepared;
            await Task.Run(() => UpdateInstaller.Install(ready, appDir));
        }
        catch (OperationCanceledException) when (_phase == Phase.Working)
        {
            // Annulé par l'utilisateur : rien n'a été modifié
            prepared?.Dispose();
            _phase = Phase.Confirm;
            Close();
            return;
        }
        catch (Exception ex)   // UpdateInstallException (message prêt à afficher) ou erreur imprévue
        {
            prepared?.Dispose();
            Fail(ex.Message);
            return;
        }
        prepared.Dispose();

        // Nouvelle version en place : déconnexion propre puis redémarrage (cette instance s'arrête)
        ProgressText.Text = Tr.T("UpdateRestarting");
        await _app.RestartAfterUpdateAsync();
    }

    private void Fail(string reason)
    {
        _error = reason;
        _phase = Phase.Failed;
        _cancel?.Dispose();
        _cancel = null;
        Refresh();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        switch (_phase)
        {
            case Phase.Working:
                // Fermeture pendant le téléchargement : annulation, la fenêtre se ferme quand c'est fait
                e.Cancel = true;
                if (_cancel is { IsCancellationRequested: false })
                {
                    _cancel.Cancel();
                    Refresh();
                }
                break;
            case Phase.Installing when !_app.IsQuitting:
                e.Cancel = true;   // remplacement en cours : on ne s'interrompt pas
                break;
        }
        base.OnClosing(e);
    }

    protected override void OnClosed(EventArgs e)
    {
        Tr.I.PropertyChanged -= OnLanguageChanged;
        _cancel?.Dispose();
        base.OnClosed(e);
    }
}
