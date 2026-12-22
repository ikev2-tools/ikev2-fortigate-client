using System.ServiceProcess;
using FortiVpnClient.Core.Ipc;
using FortiVpnClient.Core.Updates;

namespace FortiVpnClient.Service;

public sealed class VpnWindowsService : ServiceBase
{
    public const string Name = InstalledUpdate.ServiceName;
    private VpnHost? _host;

    public VpnWindowsService()
    {
        ServiceName = Name;
        CanStop = true;
        CanShutdown = true;
    }

    protected override void OnStart(string[] args)
    {
        // Seul FortiVpnClient.exe installé à côté du service peut le piloter
        string dir = AppContext.BaseDirectory;
        var journal = new FileUpdateJournal();
        _host = new VpnHost(Path.Combine(dir, UpdateInstaller.ExeName));
        // Mise à jour à la demande de l'application : le service télécharge, vérifie, puis lance l'assistant
        if (Environment.ProcessPath is { } self)
            _host.Updater = new InstalledUpdater(dir, self, journal);
        _host.Start();

        var host = _host;
        _ = Task.Run(() => FinishPreviousUpdateAsync(host, dir, journal));
    }

    // Après une mise à jour : résultat de l'assistant transmis aux applications, puis nettoyage (anciens fichiers
    // « .old » encore présents, dossiers temporaires). Résultat « en attente » : l'assistant vérifie encore que ce
    // service tient debout et peut revenir à l'ancienne version, qui a besoin des « .old » : on attend sa décision.
    private static async Task FinishPreviousUpdateAsync(VpnHost host, string dir, FileUpdateJournal journal)
    {
        try
        {
            for (int i = 0; i < 90; i++)
            {
                var result = journal.ReadResult();
                if (result is null) break;
                if (result.Outcome != UpdateOutcome.Pending)
                {
                    journal.DeleteResult();
                    host.PublishUpdateResult(result);
                    break;
                }
                if (i == 89) journal.DeleteResult();   // assistant disparu sans conclure
                await Task.Delay(2000);
            }
            UpdateInstaller.CleanupLeftovers(dir);
            // Dossiers de préparation laissés par l'assistant : dossier protégé de ProgramData (cas normal), et
            // dossier temporaire du service (anciennes versions, ou ProgramData non sûr) où seuls les dossiers
            // protégés créés par le service sont effacés (voir CleanupStaleStaging)
            if (InstalledUpdate.ServiceStagingRoot() is { } stagingRoot)
                UpdateInstaller.CleanupStaleStaging(TimeSpan.FromMinutes(30), stagingRoot);
            UpdateInstaller.CleanupStaleStaging(TimeSpan.FromMinutes(30));
        }
        catch (Exception ex)
        {
            journal.Log("Nettoyage après mise à jour : " + ex.Message);
        }
    }

    // Arrêt du service ou de Windows : déconnexion propre (Delete IKE, adaptateur supprimé)
    protected override void OnStop() => StopHost();
    protected override void OnShutdown() => StopHost();

    private void StopHost()
    {
        RequestAdditionalTime(30_000);
        _host?.StopAsync().Wait(TimeSpan.FromSeconds(25));
        _host = null;
    }
}
