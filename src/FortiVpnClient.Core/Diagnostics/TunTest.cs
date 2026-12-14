using System;
using System.Threading;
using System.Threading.Tasks;
using System.Net;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Tunnel;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Diagnostics;

// Test local de l'adaptateur WinTun (bouton « Test TUN ») : aucun échange avec le FortiGate.
// Adresses de documentation (RFC 5737) : aucune adresse réelle dans le code.
public static class TunTest
{
    private static readonly IPAddress TunnelIp = IPAddress.Parse("192.0.2.10");          // TEST-NET-1
    private static readonly Ipv4Subnet RemoteSubnet = Ipv4Subnet.Parse("198.51.100.0/24"); // TEST-NET-2
    public const string PingTarget = "198.51.100.1";

    public static async Task RunAsync(Action<string> log, int seconds = 20)
    {
        using var tun = TunDevice.Open();
        log(Loc.T($"Interface {tun.Name} créée", $"Interface {tun.Name} created"));

        string? error = await NetworkConfigurator.ConfigureAsync(tun.Name, TunnelIp, new[] { RemoteSubnet });
        if (error is not null)
        {
            log(Loc.T($"Configuration réseau échouée : {error}", $"Network configuration failed: {error}"));
            return;
        }
        log(Loc.T($"IP {TunnelIp}/32 et route {RemoteSubnet} configurées", $"IP {TunnelIp}/32 and route {RemoteSubnet} configured"));

        // Lecture pendant N secondes : on compte les paquets sortants
        int count = 0;
        var end = DateTime.UtcNow.AddSeconds(seconds);
        while (DateTime.UtcNow < end)
        {
            byte[]? p;
            if ((p = tun.Receive(500)) is not null)
            {
                count++;
                if (count == 1)
                    log(Loc.T($"Premier paquet reçu : {p.Length} octets, version IP {p[0] >> 4}",
                              $"First packet received: {p.Length} bytes, IP version {p[0] >> 4}"));
            }
        }

        log(Loc.T($"Test terminé : {count} paquet(s) reçu(s) par l'interface en {seconds} s",
                  $"Test finished: {count} packet(s) received by the interface in {seconds} s"));
        if (count == 0)
            log(Loc.T($"Aucun paquet : lance 'ping {PingTarget}' dans un autre terminal pendant le test.",
                      $"No packets: run 'ping {PingTarget}' in another terminal during the test."));
    }

}