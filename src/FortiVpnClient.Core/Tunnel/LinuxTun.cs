using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Tunnel;

// Interface TUN Linux (/dev/net/tun) : paquets IP bruts, sans en-tête (IFF_NO_PI).
// Interface non persistante : elle disparaît (avec son IP et ses routes) à la fermeture, même si le
// processus est tué. Nécessite root (ou CAP_NET_ADMIN).
[SupportedOSPlatform("linux")]
public sealed class LinuxTun : ITunDevice
{
    private const int O_RDWR = 2;
    private const int O_CLOEXEC = 0x80000;
    private const ulong TUNSETIFF = 0x400454CA;
    private const short IFF_TUN = 0x0001;
    private const short IFF_NO_PI = 0x1000;
    private const short POLLIN = 0x0001;
    private const int EINTR = 4, EAGAIN = 11, ENODEV = 19;
    // Erreurs d'écriture qui signifient « interface perdue » (supprimée, désactivée, descripteur détaché) ;
    // les autres (ENOBUFS, ENOMEM...) ne concernent que ce paquet
    private const int EIO = 5, ENXIO = 6, EBADF = 9, EBADFD = 77;
    private const int IfNameSize = 16;    // IFNAMSIZ
    private const int IfReqSize = 40;     // sizeof(struct ifreq) en 64 bits
    private const int MaxPacket = 65535;

    private int _fd = -1;
    private readonly byte[] _buffer = new byte[MaxPacket];

    public string Name { get; }

    public LinuxTun(string name)
    {
        if (name.Length == 0 || name.Length >= IfNameSize)
            throw new ArgumentException(Loc.T("Nom d'interface invalide (1 à 15 caractères).", "Invalid interface name (1 to 15 characters)."));

        _fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
        if (_fd < 0 && Marshal.GetLastPInvokeError() == ENODEV)
        {
            // errno 19 (ENODEV) : le module noyau « tun » n'est pas chargé. Le service est root : on le charge.
            LoadTunModule();
            _fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
        }
        if (_fd < 0)
        {
            int err = Marshal.GetLastPInvokeError();
            string advice = err == ENODEV
                ? Loc.T(" Le module noyau « tun » est absent : charge-le avec « sudo modprobe tun » (ou installe/active le support TUN).",
                        " The \"tun\" kernel module is missing: load it with \"sudo modprobe tun\" (or install/enable TUN support).")
                : Loc.T(" Interface TUN inaccessible.", " TUN interface not accessible.");
            throw new InvalidOperationException(Error(Loc.T("ouverture de /dev/net/tun impossible", "cannot open /dev/net/tun")) + advice);
        }

        // struct ifreq : ifr_name[16] puis ifr_flags (short)
        byte[] ifr = new byte[IfReqSize];
        System.Text.Encoding.ASCII.GetBytes(name, ifr);
        BitConverter.TryWriteBytes(ifr.AsSpan(IfNameSize), (short)(IFF_TUN | IFF_NO_PI));
        if (ioctl(_fd, TUNSETIFF, ifr) < 0)
        {
            string msg = Error(Loc.T($"création de l'interface {name} impossible", $"cannot create interface {name}"));
            close(_fd);
            _fd = -1;
            throw new InvalidOperationException(msg + Loc.T(" Lance la commande avec sudo.", " Run the command with sudo."));
        }
        Name = System.Text.Encoding.ASCII.GetString(ifr, 0, IfNameSize).TrimEnd('\0');
    }

    public byte[]? Receive(int timeoutMs)
    {
        var pfd = new PollFd { fd = _fd, events = POLLIN };
        int r = poll(ref pfd, 1, timeoutMs);
        if (r == 0) return null;
        if (r < 0)
        {
            if (Marshal.GetLastPInvokeError() == EINTR) return null;
            throw new TunDeviceLostException(Error(Loc.T("lecture de l'interface impossible", "cannot read from the interface")));
        }

        long n = read(_fd, _buffer, _buffer.Length);
        if (n < 0)
        {
            int err = Marshal.GetLastPInvokeError();
            if (err is EINTR or EAGAIN) return null;
            throw new TunDeviceLostException(Error(Loc.T("lecture de l'interface impossible", "cannot read from the interface")));
        }
        return n == 0 ? null : _buffer.AsSpan(0, (int)n).ToArray();
    }

    public void Send(ReadOnlySpan<byte> packet)
    {
        long n = write(_fd, packet.ToArray(), packet.Length);
        if (n < 0)
        {
            int err = Marshal.GetLastPInvokeError();
            if (err is EIO or ENXIO or EBADF or EBADFD or ENODEV)
                throw new TunDeviceLostException(Error(Loc.T("interface du tunnel perdue", "tunnel interface lost")));
            throw new InvalidOperationException(Error(Loc.T("paquet refusé par l'interface", "packet refused by the interface")));
        }
    }

    public void Dispose()
    {
        if (_fd >= 0)
        {
            close(_fd);
            _fd = -1;
        }
    }

    private static string Error(string what) => $"{what} (errno {Marshal.GetLastPInvokeError()}).";

    // Charge le module « tun » (le service tourne en root). Sans effet si déjà chargé ou si modprobe est absent.
    private static void LoadTunModule()
    {
        foreach (var modprobe in new[] { "/sbin/modprobe", "/usr/sbin/modprobe", "/usr/bin/modprobe", "/bin/modprobe" })
        {
            if (!File.Exists(modprobe)) continue;
            try
            {
                using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(modprobe, "tun")
                { UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true });
                p?.WaitForExit(5000);
            }
            catch (Exception) { /* module non chargeable : l'ouverture échouera avec un message clair */ }
            return;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PollFd
    {
        public int fd;
        public short events;
        public short revents;
    }

    [DllImport("libc", SetLastError = true)] private static extern int open(string path, int flags);
    [DllImport("libc", SetLastError = true)] private static extern int close(int fd);
    [DllImport("libc", SetLastError = true)] private static extern int ioctl(int fd, ulong request, byte[] arg);
    [DllImport("libc", SetLastError = true)] private static extern int poll(ref PollFd fds, ulong nfds, int timeout);
    [DllImport("libc", SetLastError = true)] private static extern long read(int fd, byte[] buf, long count);
    [DllImport("libc", SetLastError = true)] private static extern long write(int fd, byte[] buf, long count);
}
