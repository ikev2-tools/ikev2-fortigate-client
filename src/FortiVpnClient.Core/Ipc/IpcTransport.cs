using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace FortiVpnClient.Core.Ipc;

// Une application connectée au service : son flux, et qui elle est (pour le journal)
public sealed class IpcConnection : IDisposable
{
    public IpcConnection(Stream stream, string who)
    {
        Stream = stream;
        Who = who;
    }

    public Stream Stream { get; }
    public string Who { get; }

    public void Dispose() => Stream.Dispose();
}

// Côté service : accepte les applications AUTORISÉES uniquement (les autres sont refusées et signalées)
//  - Windows : pipe nommé avec ACL, seul FortiVpnClient.exe installé est accepté ;
//  - Linux : socket Unix réservé à root et au groupe « fortivpn », compte du client vérifié par le noyau.
public interface IIpcListener : IDisposable
{
    string Description { get; }

    // Prochaine application autorisée. refused : appelé pour chaque connexion refusée
    Task<IpcConnection> AcceptAsync(Action<string> refused, CancellationToken ct);
}

// Côté application : se connecte au service et vérifie que c'est bien lui (compte Système / root)
public interface IIpcConnector
{
    Task<Stream> ConnectAsync(CancellationToken ct);
}

public static class IpcTransports
{
    public const string LinuxSocketDirectory = "/run/fortivpnd";
    public const string LinuxSocketPath = LinuxSocketDirectory + "/daemon.sock";
    public const string LinuxGroup = "fortivpn";

    // Connecteur du système courant
    public static IIpcConnector DefaultConnector()
    {
        if (OperatingSystem.IsWindows()) return new WindowsPipeConnector();
        if (OperatingSystem.IsLinux()) return new UnixSocketConnector(LinuxSocketPath);
        throw new PlatformNotSupportedException();
    }
}
