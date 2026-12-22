using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Platform;
using FortiVpnClient.Core.Session;
using FortiVpnClient.Core.Tunnel;

namespace FortiVpnClient.Cli;

// « fortivpn connect » : une connexion au premier plan jusqu'à Ctrl+C / SIGTERM (systemctl stop, fortivpn disconnect).
// Plusieurs connexions possibles en même temps : un processus par connexion (ou le service fortivpnd),
// chacune avec son interface (fortivpn0, fortivpn1...), son verrou et son fichier d'état (LinuxRuntimeState).
// Codes de sortie (utilisés par systemd pour relancer ou non) :
//   0 arrêt demandé ; 2 échec de connexion (réseau) ; 3 coupure en cours de session : relance ;
//   4 erreur durable (profil, PSK, identifiant ou mot de passe refusés) : PAS de relance,
//     pour ne pas verrouiller le compte à force d'essais.
[SupportedOSPlatform("linux")]
internal static class Connection
{
    public const int ExitStopped = 0, ExitConnectFailed = 2, ExitDropped = 3, ExitPermanent = 4;
    private const int SIGTERM = 15;

    public static async Task<int> RunAsync(string nameOrId)
    {
        var profile = Program.Find(nameOrId);

        using var lockFile = LinuxRuntimeState.TryLock(profile.Id)
            ?? throw new CliException(Loc.T($"« {profile.Name} » est déjà connectée (voir « sudo fortivpn status »).",
                                            $"\"{profile.Name}\" is already connected (see \"sudo fortivpn status\")."));

        // Les autres connexions (autres processus, service) : leurs réseaux sont réservés
        TunnelRegistry.External = LinuxRuntimeState.OtherProcessClaims;

        var session = new VpnSession(Log);
        var stop = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ended = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        void OnSignal(PosixSignalContext ctx)
        {
            ctx.Cancel = true;   // arrêt propre (Delete envoyé au FortiGate) au lieu d'une sortie brutale
            stop.TrySetResult();
        }
        using var sigInt = PosixSignalRegistration.Create(PosixSignal.SIGINT, OnSignal);
        using var sigTerm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, OnSignal);

        bool connected = false;
        session.StateChanged += () =>
        {
            LinuxRuntimeState.Write(profile.Id, profile.Name, session);
            if (connected && session.State == VpnState.Disconnected) ended.TrySetResult();
        };

        var connectTask = session.ConnectAsync(profile);
        if (await Task.WhenAny(connectTask, stop.Task) == stop.Task)
        {
            await session.StopAsync(Loc.T("arrêt demandé", "stop requested"));
            LinuxRuntimeState.Delete(profile.Id);
            return ExitStopped;
        }
        await connectTask;

        if (session.State != VpnState.Connected)
        {
            LinuxRuntimeState.Delete(profile.Id);
            // FortiGate différent de celui enregistré : indiquer comment confirmer un changement légitime
            if (session.ServerIdentityChanged)
                Log(Loc.T($"Si le changement est légitime : sudo fortivpn trust {profile.Name}",
                          $"If the change is legitimate: sudo fortivpn trust {profile.Name}"));
            var stage = session.LastProblem?.Stage;
            return stage is ConnectStage.Profile or ConnectStage.PskAuth or ConnectStage.UserAuth
                ? ExitPermanent : ExitConnectFailed;
        }
        connected = true;
        LinuxRuntimeState.Write(profile.Id, profile.Name, session);
        Log(Loc.T("Ctrl+C pour se déconnecter.", "Ctrl+C to disconnect."));

        // Compteurs de trafic rafraîchis pour « fortivpn status »
        using var refresh = new CancellationTokenSource();
        _ = Task.Run(async () =>
        {
            while (!refresh.IsCancellationRequested)
            {
                try { await Task.Delay(5000, refresh.Token); } catch (OperationCanceledException) { break; }
                LinuxRuntimeState.Write(profile.Id, profile.Name, session);
            }
        });

        var first = await Task.WhenAny(stop.Task, ended.Task);
        refresh.Cancel();
        if (first == stop.Task)
        {
            await session.StopAsync(Loc.T("arrêt demandé", "stop requested"));
            LinuxRuntimeState.Delete(profile.Id);
            return ExitStopped;
        }
        LinuxRuntimeState.Delete(profile.Id);
        return ExitDropped;
    }

    public static int PrintStatus()
    {
        var all = LinuxRuntimeState.ReadAll();
        if (all.Count == 0)
        {
            Console.WriteLine(Loc.T("Aucune connexion active", "No active connection"));
            return 0;
        }
        foreach (var s in all.OrderBy(s => s.Name))
        {
            var v = s.Values;
            Console.WriteLine($"● {v.GetValueOrDefault("describe", "")}");
            if (v.TryGetValue("device", out var dev) && dev.Length > 0)
            {
                if (v.GetValueOrDefault("fulltunnel") == "1")
                    Console.WriteLine(Loc.T($"   Interface {dev}, tout ton trafic passe par le site (pas de split tunnel)",
                                            $"   Interface {dev}, all your traffic goes through the site (no split tunnel)"));
                else
                    Console.WriteLine(Loc.T($"   Interface {dev}, réseaux {v.GetValueOrDefault("routes", "")}",
                                            $"   Interface {dev}, networks {v.GetValueOrDefault("routes", "")}"));
            }
            if (v.TryGetValue("sent", out var sent) && v.TryGetValue("received", out var received))
                Console.WriteLine(Loc.T($"   Trafic : {sent} Ko envoyés, {received} Ko reçus", $"   Traffic: {sent} KB sent, {received} KB received"));
            if (v.TryGetValue("problem", out var problem) && problem.Length > 0)
                Console.WriteLine($"   ⚠ {problem}");
        }
        return 0;
    }

    // « fortivpn disconnect <nom> » ou « --all » : demande l'arrêt propre au processus de la connexion.
    // Une connexion du service fortivpnd se coupe depuis l'application (le service porte plusieurs connexions).
    public static int Disconnect(string target)
    {
        var all = LinuxRuntimeState.ReadAll();
        List<LinuxRuntimeState.Entry> chosen;
        if (target is "--all" or "-a" or "all")
        {
            chosen = all;
        }
        else
        {
            var profile = Program.Find(target, confirmOwned: false);   // déconnecter : sans risque
            chosen = all.Where(s => s.Id == profile.Id).ToList();
            if (chosen.Count == 0)
            {
                Console.WriteLine(Loc.T($"« {profile.Name} » n'est pas connectée.", $"\"{profile.Name}\" is not connected."));
                return 0;
            }
        }
        if (chosen.Count == 0)
        {
            Console.WriteLine(Loc.T("Aucune connexion active", "No active connection"));
            return 0;
        }

        int daemonPid = Daemon.RunningPid();
        foreach (var s in chosen)
        {
            if (s.Pid == daemonPid)
            {
                Console.WriteLine(Loc.T($"« {s.Name} » est tenue par l'application (service fortivpnd) : coupe-la depuis l'application.",
                                        $"\"{s.Name}\" is held by the application (fortivpnd service): disconnect it from the application."));
                continue;
            }
            if (kill(s.Pid, SIGTERM) == 0)
                Console.WriteLine(Loc.T($"Déconnexion de « {s.Name} » demandée.", $"Disconnecting \"{s.Name}\"."));
            else
                Console.Error.WriteLine(Loc.T($"Impossible d'arrêter « {s.Name} » (processus {s.Pid}).", $"Cannot stop \"{s.Name}\" (process {s.Pid})."));
        }
        return 0;
    }

    private static readonly object LogLock = new();
    internal static void Log(string message)
    {
        lock (LogLock)
            Console.WriteLine($"{DateTime.Now:HH:mm:ss} {message}");
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int kill(int pid, int sig);
}
