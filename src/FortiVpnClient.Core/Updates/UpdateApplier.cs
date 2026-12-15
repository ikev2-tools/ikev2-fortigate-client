using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Updates;

// Pilotage du service Windows par l'assistant (gestionnaire de services ; remplacé par un faux dans les tests).
// Stop / Start lèvent une exception si le service n'atteint pas l'état voulu dans le délai.
public interface IServiceControl
{
    void Stop(TimeSpan timeout);
    void Start(TimeSpan timeout);
    bool IsRunning();
    // false : le processus tourne encore après le délai
    bool WaitForProcessExit(int pid, TimeSpan timeout);
}

// Travail de l'assistant de mise à jour (FortiVpnClient.Service.exe --apply-update, compte Système), arguments déjà
// validés (InstalledUpdate.ParseApplyArguments) :
//  1. liste des fichiers relue dans le dossier protégé ; programmes présents (et version vérifiée sous Windows) ;
//  2. arrêt du service (qui a déjà coupé les connexions) et attente de la fin de son processus ;
//  3. remplacement par renommage (UpdateInstaller.SwapIn) : en cas d'échec, tout est remis en place ;
//  4. démarrage du nouveau service, qui doit encore tourner après « settle » ; sinon arrêt, retour à l'ancienne
//     version (FileSwap.Rollback) et redémarrage de l'ancien service ;
//  5. résultat écrit (Succeeded / Failed) ; en cas d'échec, le service est toujours redémarré si possible.
// Pendant l'étape 4, le résultat est « Pending » : le nouveau service attend le résultat final avant de nettoyer
// les « .old » (indispensables au retour arrière).
public static class UpdateApplier
{
    public static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan StartTimeout = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan ExitTimeout = TimeSpan.FromSeconds(30);

    public static bool Run(ApplyArguments a, IServiceControl service, IUpdateJournal journal, TimeSpan settle, bool verifyVersions = true)
    {
        string v = a.Version.ToString(3);
        journal.Log($"Assistant : installation de la version {v} depuis {a.FilesDirectory} vers {a.InstallDirectory}");

        // 1. Contenu à installer (le service a déjà tout vérifié ; on relit la liste dans le dossier protégé)
        IReadOnlyList<string> files;
        try
        {
            files = UpdateInstaller.ListInstallableFiles(a.FilesDirectory);
            foreach (string required in new[] { UpdateInstaller.ExeName, UpdateInstaller.ServiceExeName, UpdateInstaller.WintunName })
                if (!files.Contains(required, StringComparer.OrdinalIgnoreCase))
                    throw new UpdateInstallException(Loc.T($"{required} absent des fichiers téléchargés", $"{required} missing from the downloaded files"));
            if (!File.Exists(Path.Combine(a.InstallDirectory, UpdateInstaller.ServiceExeName)))
                throw new UpdateInstallException(Loc.T($"{UpdateInstaller.ServiceExeName} absent de {a.InstallDirectory}",
                                                       $"{UpdateInstaller.ServiceExeName} missing from {a.InstallDirectory}"));
            if (verifyVersions && OperatingSystem.IsWindows())
            {
                UpdateInstaller.VerifyFileVersion(Path.Combine(a.FilesDirectory, UpdateInstaller.ExeName), a.Version);
                UpdateInstaller.VerifyFileVersion(Path.Combine(a.FilesDirectory, UpdateInstaller.ServiceExeName), a.Version);
            }
        }
        catch (Exception ex) when (ex is UpdateInstallException or IOException or UnauthorizedAccessException)
        {
            return Failed(journal, a, ex.Message, service, restart: false);
        }

        // 2. Arrêt du service
        try
        {
            journal.Log("Arrêt du service…");
            service.Stop(StopTimeout);
        }
        catch (Exception ex)
        {
            return Failed(journal, a, Loc.T($"arrêt du service impossible : {ex.Message}", $"cannot stop the service: {ex.Message}"), service, restart: true);
        }
        if (!service.WaitForProcessExit(a.ServicePid, ExitTimeout))
            journal.Log($"Le processus {a.ServicePid} du service tourne encore : remplacement par renommage quand même");

        // 3. Remplacement des fichiers
        UpdateInstaller.FileSwap swap;
        try
        {
            journal.Log($"Remplacement de {files.Count} fichier(s)…");
            swap = UpdateInstaller.SwapIn(a.FilesDirectory, a.InstallDirectory, files);
        }
        catch (UpdateInstallException ex)
        {
            return Failed(journal, a, ex.Message, service, restart: true);
        }

        // 4. Démarrage de la nouvelle version
        journal.WriteResult(new UpdateResult(UpdateOutcome.Pending, a.Version, ""));
        string? startProblem = null;
        try
        {
            journal.Log("Démarrage du service mis à jour…");
            service.Start(StartTimeout);
            if (settle > TimeSpan.Zero) Thread.Sleep(settle);
            if (!service.IsRunning())
                startProblem = Loc.T("le service mis à jour s'est arrêté juste après son démarrage", "the updated service stopped right after starting");
        }
        catch (Exception ex)
        {
            startProblem = Loc.T($"le service mis à jour ne démarre pas : {ex.Message}", $"the updated service does not start: {ex.Message}");
        }

        if (startProblem is not null)
        {
            journal.Log(startProblem + " — retour à l'ancienne version");
            try { service.Stop(StopTimeout); }
            catch (Exception ex) { journal.Log($"Arrêt du service mis à jour : {ex.Message}"); }
            try
            {
                swap.Rollback();
            }
            catch (UpdateInstallException ex)
            {
                return Failed(journal, a, startProblem + " ; " + ex.Message, service, restart: true);
            }
            return Failed(journal, a, startProblem + Loc.T(" ; l'ancienne version a été remise en place", "; the previous version was restored"),
                service, restart: true);
        }

        // 5. Terminé : anciens fichiers supprimés quand c'est possible (ceux encore ouverts : au prochain démarrage)
        swap.Commit();
        journal.WriteResult(new UpdateResult(UpdateOutcome.Succeeded, a.Version, ""));
        journal.Log($"Version {v} installée");
        UpdateInstaller.TryDeleteDirectory(a.FilesDirectory);   // le dossier « helper » (en cours d'utilisation) est effacé plus tard
        return true;
    }

    private static bool Failed(IUpdateJournal journal, ApplyArguments a, string reason, IServiceControl service, bool restart)
    {
        journal.Log("Échec : " + reason);
        journal.WriteResult(new UpdateResult(UpdateOutcome.Failed, a.Version, reason));
        if (restart)
        {
            try
            {
                service.Start(StartTimeout);
                journal.Log("Service redémarré (version précédente)");
            }
            catch (Exception ex) { journal.Log($"Redémarrage du service impossible : {ex.Message}"); }
        }
        return false;
    }
}
