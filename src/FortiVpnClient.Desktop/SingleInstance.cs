using System.Net.Sockets;

namespace FortiVpnClient.Desktop;

// Une seule instance par utilisateur : socket Unix privé dans le dossier de session de l'utilisateur
// ($XDG_RUNTIME_DIR, droits 700). Un second lancement y envoie « show » puis s'arrête.
// (Windows : socket Unix aussi, pris en charge depuis Windows 10, dans le dossier temporaire de l'utilisateur.)
internal static class SingleInstance
{
    private static Socket? _server;

    private static string SocketPath
    {
        get
        {
            string? dir = Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR");
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) dir = Path.GetTempPath();
            return Path.Combine(dir, $"fortivpn-gui-{Environment.UserName}.sock");
        }
    }

    // true : une instance tourne déjà et a été prévenue
    public static bool SignalExisting()
    {
        try
        {
            using var client = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            client.Connect(new UnixDomainSocketEndPoint(SocketPath));
            client.Send("show"u8.ToArray());
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    // Écoute les demandes « show » des lancements suivants
    public static void Listen(Action show)
    {
        try
        {
            string path = SocketPath;
            if (File.Exists(path)) File.Delete(path);   // instance précédente arrêtée brutalement
            _server = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            _server.Bind(new UnixDomainSocketEndPoint(path));
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            _server.Listen(2);
            _ = Task.Run(async () =>
            {
                while (true)
                {
                    using var c = await _server.AcceptAsync();
                    var buffer = new byte[8];
                    int n = await c.ReceiveAsync(buffer);
                    if (n == 4 && buffer.AsSpan(0, 4).SequenceEqual("show"u8))
                        show();
                }
            });
        }
        catch (Exception) { /* sans instance unique : pas grave */ }
    }
}
