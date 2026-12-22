using System;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Threading;
using System.Threading.Tasks;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Ipc;

// Socket Unix local du service Linux (fortivpnd, root).
//  - Fichier /run/fortivpnd/daemon.sock : root:fortivpn, droits 660 → seuls root et le groupe « fortivpn »
//    peuvent s'y connecter (jamais joignable depuis le réseau).
//  - Le compte du client est lu dans le noyau (SO_PEERCRED) et revérifié : root ou membre du groupe.
//    Il identifie aussi l'appelant pour le moteur (« uid:<n> », root = administrateur).
[SupportedOSPlatform("linux")]
public sealed class UnixSocketListener : IIpcListener
{
    private const UnixFileMode SocketMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite;
    private const UnixFileMode DirMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                                      | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute;   // 711 : traversable, pas listable

    private readonly Socket _socket;
    private readonly uint? _groupId;
    private readonly RefusalLogLimiter _refusals = new();   // un compte refusé en boucle ne remplit pas le journal

    public string Description { get; }

    public UnixSocketListener(string path, string group)
    {
        string dir = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(dir, DirMode);
        File.SetUnixFileMode(dir, DirMode);
        if (File.Exists(path)) File.Delete(path);   // socket d'une exécution précédente (dossier réservé à root)

        _groupId = UnixPeer.GroupId(group);
        _socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        _socket.Bind(new UnixDomainSocketEndPoint(path));
        if (_groupId is { } gid)
        {
            UnixPeer.Chown(path, 0, gid);
            File.SetUnixFileMode(path, SocketMode);
            Description = Loc.T($"{path} (root et groupe {group})", $"{path} (root and group {group})");
        }
        else
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            Description = Loc.T($"{path} (root uniquement : groupe {group} absent)", $"{path} (root only: group {group} missing)");
        }
        _socket.Listen(8);
    }

    public async Task<IpcConnection> AcceptAsync(Action<string> refused, CancellationToken ct)
    {
        while (true)
        {
            var client = await _socket.AcceptAsync(ct);
            var peer = UnixPeer.Of(client);
            bool allowed = peer is { } p && (p.Uid == 0 || (_groupId is { } gid && UnixPeer.IsInGroup(p.Pid, p.Gid, gid)));
            string who = peer is { } q ? $"uid {q.Uid} (PID {q.Pid})" : Loc.T("inconnu", "unknown");
            if (!allowed)
            {
                string key = peer is { } k ? $"uid:{k.Uid}" : "?";   // par compte (le PID change à chaque essai)
                if (_refusals.Filter(key, Loc.T($"Connexion refusée : compte non autorisé ({who}). Ajoute-le au groupe « {IpcTransports.LinuxGroup} ».",
                                                $"Connection refused: unauthorized account ({who}). Add it to the \"{IpcTransports.LinuxGroup}\" group.")) is { } m)
                    refused(m);
                client.Dispose();
                continue;
            }
            // Compte du client (noyau) : root = administrateur ; sinon chaque utilisateur ne gère que ses connexions
            uint uid = peer!.Value.Uid;
            return new IpcConnection(new NetworkStream(client, ownsSocket: true), who, $"uid:{uid}", isAdmin: uid == 0);
        }
    }

    public void Dispose() => _socket.Dispose();
}

// Côté application : se connecte au socket et vérifie que l'autre bout est bien root (SO_PEERCRED)
[SupportedOSPlatform("linux")]
public sealed class UnixSocketConnector : IIpcConnector
{
    private readonly string _path;

    public UnixSocketConnector(string path) => _path = path;

    public async Task<Stream> ConnectAsync(CancellationToken ct)
    {
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(_path), ct);
        }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.AccessDenied)
        {
            socket.Dispose();
            throw new UnauthorizedAccessException(Loc.T(
                $"accès au service refusé : ajoute ton compte au groupe « {IpcTransports.LinuxGroup} » (sudo usermod -aG {IpcTransports.LinuxGroup} $USER), puis reconnecte ta session",
                $"access to the service denied: add your account to the \"{IpcTransports.LinuxGroup}\" group (sudo usermod -aG {IpcTransports.LinuxGroup} $USER), then log in again"));
        }
        catch (SocketException)
        {
            socket.Dispose();
            throw new IOException(Loc.T("le service fortivpnd ne répond pas (sudo systemctl start fortivpnd)",
                                        "the fortivpnd service does not respond (sudo systemctl start fortivpnd)"));
        }

        if (UnixPeer.Of(socket) is not { Uid: 0 })
        {
            socket.Dispose();
            throw new UnauthorizedAccessException(Loc.T("le service n'appartient pas à root : refusé", "the service is not owned by root: refused"));
        }
        return new NetworkStream(socket, ownsSocket: true);
    }
}

// Identité de l'autre bout d'un socket Unix, donnée par le noyau (impossible à falsifier par le client)
[SupportedOSPlatform("linux")]
internal static class UnixPeer
{
    private const int SOL_SOCKET = 1;
    private const int SO_PEERCRED = 17;

    [StructLayout(LayoutKind.Sequential)]
    public struct UCred
    {
        public int Pid;
        public uint Uid;
        public uint Gid;
    }

    public static UCred? Of(Socket socket)
    {
        uint len = (uint)Marshal.SizeOf<UCred>();
        int fd = (int)socket.Handle;
        return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, out UCred cred, ref len) == 0 ? cred : null;
    }

    // Groupe principal ou groupes secondaires du processus (lus dans /proc/<pid>/status, ligne « Groups: »)
    public static bool IsInGroup(int pid, uint primaryGid, uint gid)
    {
        if (primaryGid == gid) return true;
        try
        {
            var line = File.ReadLines($"/proc/{pid}/status").FirstOrDefault(l => l.StartsWith("Groups:", StringComparison.Ordinal));
            return line is not null && line[7..].Split(' ', '\t', StringSplitOptions.RemoveEmptyEntries)
                .Any(g => uint.TryParse(g, out uint v) && v == gid);
        }
        catch (Exception)
        {
            return false;
        }
    }

    // struct group { char *gr_name; char *gr_passwd; gid_t gr_gid; char **gr_mem; } : gr_gid après deux pointeurs
    public static uint? GroupId(string name)
    {
        IntPtr g = getgrnam(name);
        return g == IntPtr.Zero ? null : (uint)Marshal.ReadInt32(g, 2 * IntPtr.Size);
    }

    public static void Chown(string path, uint uid, uint gid)
    {
        if (chown(path, uid, gid) != 0)
        {
            int errno = Marshal.GetLastPInvokeError();
            throw new IOException(Loc.T($"chown {path} impossible (errno {errno}).", $"chown {path} failed (errno {errno})."));
        }
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int getsockopt(int sockfd, int level, int optname, out UCred optval, ref uint optlen);

    [DllImport("libc", SetLastError = true)]
    private static extern IntPtr getgrnam(string name);

    [DllImport("libc", SetLastError = true)]
    private static extern int chown(string path, uint owner, uint group);
}
