using System.Diagnostics;
using System.Runtime.Versioning;
using FortiVpnClient.Core.Ipc;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Updates;

// Mise à jour faite par le service (VpnHost.Updater) : voir InstalledUpdate pour le déroulement complet
public interface IInstalledUpdater
{
    // Relit la dernière publication, télécharge et vérifie la version installable (report : étapes),
    // appelle beforeApply (le service annonce l'étape Applying et coupe les connexions ; il peut encore refuser en
    // levant UpdateInstallException),
    // puis lance l'assistant qui arrête ce service, remplace les fichiers et le redémarre.
    // Ne revient que si l'assistant a échoué SANS arrêter le service : UpdateInstallException.
    // OperationCanceledException : annulé avant beforeApply (rien n'a changé).
    // requestedBy : compte et programme qui ont demandé la mise à jour (pour le journal).
    Task RunAsync(string requestedBy, Func<Version, Task> beforeApply, Action<IpcUpdateStatus> report, CancellationToken ct);
}

[SupportedOSPlatform("windows")]
public sealed class InstalledUpdater : IInstalledUpdater
{
    private readonly string _installDirectory;
    private readonly string _serviceExePath;
    private readonly FileUpdateJournal _journal;

    // installDirectory : dossier du service (Program Files\FortiVpnClient) ; serviceExePath : programme du service,
    // copié comme assistant (il est dans Program Files : seuls les administrateurs peuvent le modifier)
    public InstalledUpdater(string installDirectory, string serviceExePath, FileUpdateJournal journal)
    {
        _installDirectory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(installDirectory));
        _serviceExePath = Path.GetFullPath(serviceExePath);
        _journal = journal;
    }

    public async Task RunAsync(string requestedBy, Func<Version, Task> beforeApply, Action<IpcUpdateStatus> report, CancellationToken ct)
    {
        _journal.Log($"Mise à jour demandée par {requestedBy}");
        report(new IpcUpdateStatus { Stage = IpcUpdateStage.Checking });
        var info = await UpdateChecker.CheckAsync(ct).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        if (info is null)
            throw new UpdateInstallException(Loc.T("le service n'a pas pu lire la dernière version sur GitHub (accès à Internet ?)",
                                                   "the service could not read the latest version on GitHub (Internet access?)"));
        if (!info.IsNewer)
            throw new UpdateInstallException(Loc.T(
                $"aucune version plus récente que la {UpdateChecker.CurrentVersion.ToString(3)} installée (dernière publiée : {info.Latest.ToString(3)})",
                $"no version newer than the installed {UpdateChecker.CurrentVersion.ToString(3)} (latest published: {info.Latest.ToString(3)})"));

        string version = info.Latest.ToString(3);
        _journal.Log($"Mise à jour {UpdateChecker.CurrentVersion.ToString(3)} → {version} : téléchargement et vérification");
        var progress = new UpdateInstaller.InlineProgress<UpdateProgress>(p => report(new IpcUpdateStatus
        {
            Stage = p.Stage switch
            {
                UpdateStage.Downloading => IpcUpdateStage.Downloading,
                UpdateStage.Verifying => IpcUpdateStage.Verifying,
                _ => IpcUpdateStage.Extracting
            },
            Version = version,
            Done = p.Done,
            Total = p.Total
        }));

        PreparedUpdate prepared;
        try
        {
            prepared = await UpdateInstaller.PrepareAsync(info, progress, ct, UpdatePackage.Installer,
                stagingRoot: InstalledUpdate.ServiceStagingRoot()).ConfigureAwait(false);
        }
        catch (UpdateInstallException ex)
        {
            _journal.Log("Échec de la préparation : " + ex.Message);
            throw;
        }

        try
        {
            // Assistant : copie de ce programme dans le dossier protégé (jamais lancé depuis un endroit modifiable
            // par un utilisateur ; il ne dépend pas des fichiers qu'il remplace)
            string helperDir = Path.Combine(prepared.StagingDirectory, InstalledUpdate.HelperFolder);
            Directory.CreateDirectory(helperDir);
            string helperExe = Path.Combine(helperDir, UpdateInstaller.ServiceExeName);
            File.Copy(_serviceExePath, helperExe);
            ct.ThrowIfCancellationRequested();

            // Point de non-retour : le service annonce l'étape Applying et coupe les connexions, puis l'assistant l'arrête
            await beforeApply(info.Latest).ConfigureAwait(false);

            var psi = new ProcessStartInfo(helperExe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = helperDir
            };
            foreach (string arg in InstalledUpdate.BuildApplyArguments(prepared.FilesDirectory, _installDirectory, Environment.ProcessId, info.Latest))
                psi.ArgumentList.Add(arg);

            _journal.DeleteResult();
            using var helper = Process.Start(psi)
                ?? throw new UpdateInstallException(Loc.T("impossible de lancer l'assistant de mise à jour", "cannot start the update helper"));
            _journal.Log($"Assistant lancé (PID {helper.Id})");

            // Normalement, l'assistant arrête ce service avant de finir : on n'arrive ici que s'il a échoué avant
            await helper.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
            var result = _journal.ReadResult();
            _journal.DeleteResult();
            throw new UpdateInstallException(result is { Outcome: UpdateOutcome.Failed, Message.Length: > 0 }
                ? result.Message
                : Loc.T($"l'assistant de mise à jour s'est arrêté (code {helper.ExitCode})", $"the update helper stopped (code {helper.ExitCode})"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            _journal.Log("Échec : " + ex.Message);
            throw new UpdateInstallException(ex.Message, ex);
        }
        finally
        {
            prepared.Dispose();   // assistant terminé (ou jamais lancé) : dossier temporaire supprimé
        }
    }
}
