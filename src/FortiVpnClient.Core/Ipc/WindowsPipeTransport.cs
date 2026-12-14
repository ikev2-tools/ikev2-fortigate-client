using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using FortiVpnClient.Core.Localization;
using Microsoft.Win32.SafeHandles;

namespace FortiVpnClient.Core.Ipc;

// Pipe nommé local du service Windows.
//  - ACL : Système et Administrateurs (contrôle total), utilisateurs connectés en local (lecture/écriture).
//    Accès réseau explicitement refusé (le pipe n'est jamais joignable depuis une autre machine).
//  - FirstPipeInstance : aucun autre programme ne peut avoir créé ce nom avant le service (squat de pipe).
//  - Vérification du client : seul l'exécutable attendu est accepté (sauf mode console de développement).
[SupportedOSPlatform("windows")]
public sealed class WindowsPipeListener : IIpcListener
{
    private readonly string? _trustedClientPath;   // null = tout client accepté (mode console de développement)
    private readonly int _maxInstances;
    private bool _first = true;

    public WindowsPipeListener(string? trustedClientPath, int maxInstances)
    {
        _trustedClientPath = trustedClientPath;
        _maxInstances = maxInstances;
    }

    public string Description => _trustedClientPath is null
        ? Loc.T("pipe local (mode développement : tout client accepté)", "local pipe (development mode: any client accepted)")
        : Loc.T("pipe local", "local pipe");

    public async Task<IpcConnection> AcceptAsync(Action<string> refused, CancellationToken ct)
    {
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            NamedPipeServerStream pipe;
            try
            {
                pipe = CreatePipe(_first);
                _first = false;
            }
            catch (Exception ex)
            {
                refused(Loc.T($"Création du canal impossible : {ex.Message}", $"Cannot create the channel: {ex.Message}"));
                await Task.Delay(5000, ct);
                continue;
            }

            try
            {
                await pipe.WaitForConnectionAsync(ct);
            }
            catch (OperationCanceledException) { pipe.Dispose(); throw; }
            catch (Exception) { pipe.Dispose(); continue; }

            if (!IsTrustedClient(pipe, out string who))
            {
                refused(Loc.T($"Connexion refusée d'un programme non autorisé : {who}", $"Connection refused from an unauthorized program: {who}"));
                pipe.Dispose();
                continue;
            }
            return new IpcConnection(pipe, who);
        }
    }

    private NamedPipeServerStream CreatePipe(bool firstInstance)
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));

        var options = PipeOptions.Asynchronous | (firstInstance ? PipeOptions.FirstPipeInstance : PipeOptions.None);
        return NamedPipeServerStreamAcl.Create(IpcProtocol.PipeName, PipeDirection.InOut, _maxInstances,
            PipeTransmissionMode.Byte, options, 0, 0, security);
    }

    // Seul l'exécutable attendu (FortiVpnClient.exe à côté du service, ou l'appli portable elle-même) est accepté
    private bool IsTrustedClient(NamedPipeServerStream pipe, out string who)
    {
        who = Loc.T("inconnu", "unknown");
        try
        {
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid))
                return false;
            using var process = Process.GetProcessById((int)pid);
            string path = process.MainModule?.FileName ?? "";
            who = $"{Path.GetFileName(path)} (PID {pid})";
            if (_trustedClientPath is null)
                return true;
            return string.Equals(Path.GetFullPath(path), Path.GetFullPath(_trustedClientPath), StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception)
        {
            return false;
        }
    }

    public void Dispose() { }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);
}

// Côté application : avant d'envoyer quoi que ce soit, on vérifie que le pipe appartient au compte Système
// ou aux Administrateurs. Un programme sans droits qui aurait créé un faux pipe du même nom (service
// arrêté) ne recevrait donc jamais les secrets.
[SupportedOSPlatform("windows")]
public sealed class WindowsPipeConnector : IIpcConnector
{
    public async Task<Stream> ConnectAsync(CancellationToken ct)
    {
        var pipe = new NamedPipeClientStream(".", IpcProtocol.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            await pipe.ConnectAsync(2000, ct);
        }
        catch (TimeoutException)
        {
            pipe.Dispose();
            throw new IOException(Loc.T("le service FortiVpnClient ne répond pas (arrêté ou non installé)",
                                        "the FortiVpnClient service does not respond (stopped or not installed)"));
        }
        catch
        {
            pipe.Dispose();
            throw;
        }

        if (!IsOwnedByService(pipe, out string owner))
        {
            pipe.Dispose();
            throw new UnauthorizedAccessException(Loc.T($"le canal du service appartient à un compte inattendu ({owner}) : refusé",
                                                        $"the service channel belongs to an unexpected account ({owner}): refused"));
        }
        return pipe;
    }

    private static bool IsOwnedByService(NamedPipeClientStream pipe, out string owner)
    {
        owner = Loc.T("inconnu", "unknown");
        try
        {
            var sid = pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            owner = sid?.Value ?? Loc.T("inconnu", "unknown");
            return sid is not null &&
                   (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                    sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
        }
        catch (Exception)
        {
            return false;
        }
    }
}
