using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using FortiVpnClient.Core.Ipc;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Platform;
using FortiVpnClient.Core.Session;
using FortiVpnClient.Core.Tunnel;

namespace FortiVpnClient.Cli;

// « fortivpn daemon » : service fortivpnd (root, lancé par systemd). Fait le travail qui demande les droits
// (tunnels, routes, DNS) pour l'application graphique, qui tourne sans droits et le pilote par le socket
// /run/fortivpnd/daemon.sock (root et groupe « fortivpn » uniquement).
// Les connexions et leurs secrets restent dans le coffre root : l'application ne les voit jamais.
[SupportedOSPlatform("linux")]
internal static class Daemon
{
    private const string PidFile = "/run/fortivpnd/daemon.pid";

    public static async Task<int> RunAsync()
    {
        var stop = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void OnSignal(PosixSignalContext ctx)
        {
            ctx.Cancel = true;   // déconnexion propre de toutes les connexions
            stop.TrySetResult();
        }
        using var sigInt = PosixSignalRegistration.Create(PosixSignal.SIGINT, OnSignal);
        using var sigTerm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, OnSignal);

        // Connexions lancées en ligne de commande : réseaux réservés, et pas de double lancement
        TunnelRegistry.External = LinuxRuntimeState.OtherProcessClaims;
        var locks = new Dictionary<Guid, FileStream>();
        var names = new Dictionary<Guid, string>();

        IIpcListener listener;
        try
        {
            listener = new UnixSocketListener(IpcTransports.LinuxSocketPath, IpcTransports.LinuxGroup);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(Loc.T($"Socket du service impossible à créer : {ex.Message}", $"Cannot create the service socket: {ex.Message}"));
            return 1;
        }

        var host = new VpnHost(listener, Console.WriteLine, managesProfiles: true)
        {
            ConnectGuard = id =>
            {
                lock (locks)
                {
                    if (locks.ContainsKey(id)) return null;
                    var l = LinuxRuntimeState.TryLock(id);
                    if (l is null)
                        return Loc.T("elle est déjà lancée en ligne de commande (sudo fortivpn disconnect <nom>)",
                                     "it is already running from the command line (sudo fortivpn disconnect <name>)");
                    locks[id] = l;
                    return null;
                }
            }
        };
        host.SessionChanged += (id, session) =>
        {
            if (session.ProfileName is { } n) lock (locks) names[id] = n;
            if (session.State == VpnState.Disconnected)
            {
                LinuxRuntimeState.Delete(id);
                lock (locks)
                {
                    if (locks.Remove(id, out var l)) l.Dispose();
                }
            }
            else
            {
                string name;
                lock (locks) name = names.GetValueOrDefault(id, id.ToString());
                LinuxRuntimeState.Write(id, name, session);
            }
        };

        try { await File.WriteAllTextAsync(PidFile, Environment.ProcessId.ToString()); } catch (Exception) { }
        host.Start();
        await stop.Task;
        await host.StopAsync();
        try { File.Delete(PidFile); } catch (Exception) { }
        return 0;
    }

    // PID du service s'il tourne (0 sinon)
    public static int RunningPid()
    {
        try
        {
            return int.TryParse(File.ReadAllText(PidFile).Trim(), out int pid) && Directory.Exists($"/proc/{pid}") ? pid : 0;
        }
        catch (Exception)
        {
            return 0;
        }
    }
}
