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
//    Une instance en attente existe en permanence (la suivante est créée AVANT d'examiner le client qui vient
//    d'arriver) : le nom ne disparaît jamais, et FirstPipeInstance est exigé dès qu'aucune instance n'est vivante.
//  - Vérification du client : seul l'exécutable attendu est accepté (sauf mode console de développement).
//  - Identité du client : compte (SID) et droits lus dans le jeton de son processus, pour les autorisations du moteur.
[SupportedOSPlatform("windows")]
public sealed class WindowsPipeListener : IIpcListener
{
    private readonly string? _trustedClientPath;   // null = tout client accepté (mode console de développement)
    private readonly int _maxInstances;
    private NamedPipeServerStream? _pending;        // instance en attente du prochain client
    private int _alive;                             // instances vivantes (en attente + clients connectés)
    private bool _disposed;
    private readonly RefusalLogLimiter _refusals = new();   // un programme refusé en boucle ne remplit pas le journal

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
            if (_pending is not null)
            {
                pipe = _pending;
                _pending = null;
            }
            else
            {
                try
                {
                    pipe = CreatePipe();
                }
                catch (Exception ex)
                {
                    refused(Loc.T($"Création du canal impossible : {ex.Message}", $"Cannot create the channel: {ex.Message}"));
                    await Task.Delay(5000, ct);
                    continue;
                }
            }

            try
            {
                await pipe.WaitForConnectionAsync(ct);
            }
            catch (OperationCanceledException) { Release(pipe); throw; }
            catch (Exception) { Release(pipe); continue; }

            // Instance suivante tout de suite : le nom reste tenu par le service pendant l'examen de ce client
            try { _pending = CreatePipe(); }
            catch (Exception) { _pending = null; }   // recréée au prochain tour (avec FirstPipeInstance si plus rien n'est vivant)

            if (!IsTrustedClient(pipe, out string who, out string program))
            {
                if (_refusals.Filter(program, Loc.T($"Connexion refusée d'un programme non autorisé : {who}", $"Connection refused from an unauthorized program: {who}")) is { } m)
                    refused(m);
                Release(pipe);
                continue;
            }
            if (!TryGetClientAccount(pipe, out string callerId, out bool isAdmin))
            {
                if (_refusals.Filter("account:" + program, Loc.T($"Connexion refusée : compte du programme illisible ({who})", $"Connection refused: cannot read the program's account ({who})")) is { } m)
                    refused(m);
                Release(pipe);
                continue;
            }
            return new IpcConnection(pipe, who, callerId, isAdmin, onDispose: () => Interlocked.Decrement(ref _alive));
        }
    }

    private void Release(NamedPipeServerStream pipe)
    {
        pipe.Dispose();
        Interlocked.Decrement(ref _alive);
    }

    // Aucune instance vivante : FirstPipeInstance (échoue si un autre programme a pris le nom entre-temps)
    private NamedPipeServerStream CreatePipe()
    {
        if (_disposed) throw new ObjectDisposedException(nameof(WindowsPipeListener));
        var pipe = CreatePipe(firstInstance: Volatile.Read(ref _alive) == 0);
        Interlocked.Increment(ref _alive);
        return pipe;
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
    // program : chemin de l'exécutable (clé de limitation du journal des refus ; le PID change à chaque essai)
    private bool IsTrustedClient(NamedPipeServerStream pipe, out string who, out string program)
    {
        who = Loc.T("inconnu", "unknown");
        program = "?";
        try
        {
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid))
                return false;
            using var process = Process.GetProcessById((int)pid);
            string path = process.MainModule?.FileName ?? "";
            program = path.ToUpperInvariant();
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

    // Compte du client, lu dans le jeton de son processus (le pipe ne permet l'emprunt d'identité qu'après une
    // première lecture, or le service parle en premier). Administrateur = compte Système, ou jeton élevé membre
    // des Administrateurs (un administrateur sans élévation UAC n'a que les droits d'un utilisateur).
    private static bool TryGetClientAccount(NamedPipeServerStream pipe, out string callerId, out bool isAdmin)
    {
        callerId = IpcConnection.UnknownCaller;
        isAdmin = false;
        try
        {
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid))
                return false;
            using var process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (process.IsInvalid)
                return false;
            if (!OpenProcessToken(process, TokenQuery | TokenDuplicate, out var token))
                return false;
            using (token)
            using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
            {
                if (identity.User is not { } sid)
                    return false;
                callerId = sid.Value;
                isAdmin = identity.IsSystem
                          || sid.IsWellKnown(WellKnownSidType.LocalSystemSid)
                          || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
                return true;
            }
        }
        catch (Exception)
        {
            return false;
        }
    }

    public void Dispose()
    {
        _disposed = true;
        var p = Interlocked.Exchange(ref _pending, null);
        if (p is not null) Release(p);
    }

    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenDuplicate = 0x0002;
    private const uint TokenQuery = 0x0008;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(SafeProcessHandle processHandle, uint desiredAccess, out SafeAccessTokenHandle tokenHandle);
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
