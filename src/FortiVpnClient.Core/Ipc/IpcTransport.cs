using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Ipc;

// Une application connectée au service : son flux, qui elle est (pour le journal), et le compte qui l'a lancée,
// lu par le système (jeton du processus client sous Windows, SO_PEERCRED sous Linux) : jamais déclaré par le client.
//  - CallerId : SID du compte Windows (« S-1-5-21-... ») ou « uid:1000 » sous Linux ;
//  - IsAdmin : compte Système, administrateur avec droits élevés (Windows), ou root (Linux).
public sealed class IpcConnection : IDisposable
{
    private readonly Action? _onDispose;
    private int _disposed;

    public IpcConnection(Stream stream, string who, string callerId = UnknownCaller, bool isAdmin = false, Action? onDispose = null)
    {
        Stream = stream;
        Who = who;
        CallerId = string.IsNullOrEmpty(callerId) ? UnknownCaller : callerId;
        IsAdmin = isAdmin;
        _onDispose = onDispose;
    }

    // Compte non identifié : traité comme un utilisateur sans droits particuliers
    public const string UnknownCaller = "?";

    public Stream Stream { get; }
    public string Who { get; }
    public string CallerId { get; }
    public bool IsAdmin { get; }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Stream.Dispose();
        _onDispose?.Invoke();
    }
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

// Refus de connexion : une ligne de journal par programme (ou compte) et par minute au plus, avec le nombre de
// refus tus depuis. Un programme qui se reconnecte en boucle ne remplit donc pas le journal récent du moteur.
internal sealed class RefusalLogLimiter
{
    private const int MaxKeys = 64;   // au-delà, tous les autres programmes partagent la même limite
    private readonly TimeSpan _interval;
    private readonly Func<DateTime> _now;
    private readonly Dictionary<string, (DateTime Last, int Suppressed)> _byKey = new();
    private readonly object _lock = new();

    public RefusalLogLimiter(TimeSpan? interval = null, Func<DateTime>? now = null)
    {
        _interval = interval ?? TimeSpan.FromMinutes(1);
        _now = now ?? (() => DateTime.UtcNow);
    }

    // Message à journaliser (avec le nombre de refus tus), ou null s'il faut se taire
    public string? Filter(string key, string message)
    {
        var now = _now();
        lock (_lock)
        {
            if (!_byKey.ContainsKey(key) && _byKey.Count >= MaxKeys)
            {
                foreach (var old in _byKey.Where(kv => now - kv.Value.Last >= _interval).Select(kv => kv.Key).ToList())
                    _byKey.Remove(old);
                if (_byKey.Count >= MaxKeys) key = "*";
            }
            if (_byKey.TryGetValue(key, out var entry) && now >= entry.Last && now - entry.Last < _interval)
            {
                _byKey[key] = (entry.Last, entry.Suppressed + 1);
                return null;
            }
            _byKey[key] = (now, 0);
            return entry.Suppressed > 0
                ? message + Loc.T($" ({entry.Suppressed} refus semblable(s) non affiché(s))", $" ({entry.Suppressed} similar refusal(s) not shown)")
                : message;
        }
    }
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
