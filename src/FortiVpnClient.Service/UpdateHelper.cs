using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;
using System.ServiceProcess;
using FortiVpnClient.Core.Updates;
using Microsoft.Win32;

namespace FortiVpnClient.Service;

// Assistant de mise à jour : « FortiVpnClient.Service.exe --apply-update <fichiers> <installation> <pid> <version> ».
// Lancé par le service (compte Système) depuis une copie de lui-même dans son dossier temporaire protégé ; il arrête
// le service, remplace les fichiers, le redémarre, et revient à l'ancienne version en cas d'échec (UpdateApplier).
// Refus : arguments invalides, compte sans droits administrateur, ou dossier différent de celui du service enregistré.
internal static class UpdateHelper
{
    public static int Run(string[] args)
    {
        var journal = new FileUpdateJournal();
        string self = Environment.ProcessPath ?? "";
        var parsed = InstalledUpdate.ParseApplyArguments(args, self, out string error);
        if (parsed is null)
        {
            journal.Log("Assistant : arguments refusés : " + error);
            return 2;
        }
        if (!IsSystemOrElevatedAdmin())
        {
            journal.Log("Assistant : refusé (compte Système ou administrateur élevé exigé)");
            return 2;
        }

        // Le dossier à mettre à jour est forcément celui du service enregistré dans Windows
        string? registered = RegisteredServiceDirectory();
        if (registered is null || !InstalledUpdate.PathEquals(registered, parsed.InstallDirectory))
        {
            string reason = $"le dossier {parsed.InstallDirectory} n'est pas celui du service enregistré ({registered ?? "introuvable"})";
            journal.Log("Assistant : refusé : " + reason);
            journal.WriteResult(new UpdateResult(UpdateOutcome.Failed, parsed.Version, reason));
            return 2;
        }

        try
        {
            return UpdateApplier.Run(parsed, new ScmServiceControl(InstalledUpdate.ServiceName), journal, TimeSpan.FromSeconds(5)) ? 0 : 1;
        }
        catch (Exception ex)
        {
            journal.Log("Assistant : erreur imprévue : " + ex);
            journal.WriteResult(new UpdateResult(UpdateOutcome.Failed, parsed.Version, ex.Message));
            try { new ScmServiceControl(InstalledUpdate.ServiceName).Start(UpdateApplier.StartTimeout); }
            catch (Exception) { }
            return 1;
        }
    }

    private static bool IsSystemOrElevatedAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        return id.IsSystem || new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    // Dossier du programme du service, d'après le registre (ImagePath « "C:\…\FortiVpnClient.Service.exe" »)
    private static string? RegisteredServiceDirectory()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + InstalledUpdate.ServiceName);
        if (key?.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string image) return null;
        image = Environment.ExpandEnvironmentVariables(image).Trim();
        string exe;
        if (image.StartsWith('"'))
        {
            int end = image.IndexOf('"', 1);
            if (end < 0) return null;
            exe = image[1..end];
        }
        else
            exe = image.Split(' ')[0];
        if (!string.Equals(Path.GetFileName(exe), "FortiVpnClient.Service.exe", StringComparison.OrdinalIgnoreCase)) return null;
        return Path.GetDirectoryName(exe);
    }

    // Gestionnaire de services Windows
    private sealed class ScmServiceControl(string name) : IServiceControl
    {
        public void Stop(TimeSpan timeout)
        {
            using var sc = new ServiceController(name);
            sc.Refresh();
            if (sc.Status == ServiceControllerStatus.Stopped) return;
            if (sc.Status != ServiceControllerStatus.StopPending)
                sc.Stop();
            sc.WaitForStatus(ServiceControllerStatus.Stopped, timeout);
        }

        public void Start(TimeSpan timeout)
        {
            using var sc = new ServiceController(name);
            sc.Refresh();
            if (sc.Status == ServiceControllerStatus.Running) return;
            if (sc.Status == ServiceControllerStatus.StopPending)
                sc.WaitForStatus(ServiceControllerStatus.Stopped, timeout);
            sc.Refresh();
            if (sc.Status != ServiceControllerStatus.StartPending && sc.Status != ServiceControllerStatus.Running)
                sc.Start();
            sc.WaitForStatus(ServiceControllerStatus.Running, timeout);
        }

        public bool IsRunning()
        {
            using var sc = new ServiceController(name);
            sc.Refresh();
            return sc.Status == ServiceControllerStatus.Running;
        }

        public bool WaitForProcessExit(int pid, TimeSpan timeout)
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                return p.WaitForExit(timeout);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception) { return true; }   // déjà terminé
        }
    }
}
