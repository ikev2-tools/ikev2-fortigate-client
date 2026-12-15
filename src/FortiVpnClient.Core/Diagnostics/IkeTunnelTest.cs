using System;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using FortiVpnClient.Core.Esp;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Tunnel;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Diagnostics;

// Test IKE complet (bouton « Test IKE ») : SA_INIT, IKE_AUTH PSK, EAP-MSCHAPv2, Child SA,
// puis tunnel ESP actif pendant 60 s et fermeture propre. Aucun secret journalisé.
public static class IkeTunnelTest
{
    private const int TunnelSeconds = 60;

    public static async Task RunAsync(VpnProfile profile, Action<string> log,
        byte[]? suppliedPsk = null, byte[]? suppliedPassword = null)
    {
        log(Loc.T($"Test IKE complet sur « {profile.Name} » (SA_INIT + PSK + EAP-MSCHAPv2 + Child SA)...",
                  $"Full IKE test on \"{profile.Name}\" (SA_INIT + PSK + EAP-MSCHAPv2 + Child SA)..."));
        var problems = profile.Validate();
        if (problems.Count > 0)
        {
            log(Loc.T("Profil invalide : ", "Invalid profile: ") + string.Join(" ", problems));
            if (suppliedPsk is not null) CryptographicOperations.ZeroMemory(suppliedPsk);
            if (suppliedPassword is not null) CryptographicOperations.ZeroMemory(suppliedPassword);
            return;
        }
        var subnets = profile.GetSubnets();
        byte[]? psk = null;
        IkeKeyMaterial? keys = null;   // effacées à la fin, même en cas d'échec
        IkeChannel? channel = null;   // fermé à la fin, même en cas d'échec
        try
        {
            var ikeSuite = profile.GetIkeSuite();
            var espSuite = profile.GetEspSuite();
            using var kex = new IkeKeyExchange(ikeSuite.Group);
            var start = await IkeConnector.StartAsync(profile.Server, profile.Transport, profile.TcpPort, kex, log, ch => channel = ch, ikeSuite);
            byte[] nonceI = start.Nonce;
            ulong spiI = start.Spi;

            var saInit = start.SaInit;
            var parsed = IkeParser.ParseSaInitResponse(saInit.Raw, ikeSuite);
            log(Loc.T($"SA_INIT : proposition acceptée (canal {start.Channel.Description}, NAT détecté : {saInit.NatDetected})",
                      $"SA_INIT: proposal accepted (channel {start.Channel.Description}, NAT detected: {saInit.NatDetected})"));

            byte[] shared = kex.ComputeSharedSecret(parsed.ResponderKePublic);
            keys = IkeKeyDerivation.Derive(shared, nonceI, parsed.ResponderNonce, spiI, saInit.ResponderSpi, ikeSuite);
            CryptographicOperations.ZeroMemory(shared);
            log(Loc.T("Clés IKE dérivées", "IKE keys derived"));

            psk = suppliedPsk ?? ProfileStore.LoadPsk(profile.Id);

            var auth = await IkeAuth.RunPskAsync(start.Channel, saInit, parsed, nonceI, keys, psk, profile.Identity, esp: espSuite);
            log(Loc.T($"AUTH PSK du FortiGate vérifié : {auth.AuthVerified}", $"FortiGate PSK AUTH verified: {auth.AuthVerified}"));

            // Sécurité : sans preuve du serveur, on n'envoie RIEN de plus (surtout pas la réponse MSCHAPv2,
            // qui permettrait à un faux serveur de casser le mot de passe hors ligne)
            if (!auth.AuthVerified)
                throw new IkeServerAuthenticationException(Loc.T("AUTH PSK du FortiGate invalide : test arrêté", "invalid FortiGate PSK AUTH: test stopped"));
            if (!auth.EapRequired)
            {
                log(Loc.T($"Child SA ESP acceptée : {auth.ChildSaAccepted}", $"ESP Child SA accepted: {auth.ChildSaAccepted}"));
                return;
            }

            byte[] pwd = suppliedPassword ?? ProfileStore.LoadPassword(profile.Id);
            try
            {
                var login = await IkeLogin.RunAsync(start.Channel, saInit, keys, auth.RawResponse,
                    nonceI, parsed.ResponderNonce, profile.Identity, pwd, subnets, childSpi: auth.ChildSpi, esp: espSuite);

                log(Loc.T($"EAP : {login.Status}", $"EAP: {login.Status}"));
                log(Loc.T($"Réseaux accordés par le FortiGate : {login.AcceptedTsR}", $"Networks granted by the FortiGate: {login.AcceptedTsR}") +
                    (subnets.Count == 0 ? Loc.T(" (demande automatique)", " (automatic request)") : ""));
                log(Loc.T($"Child SA ESP acceptée : {login.ChildSaAccepted}", $"ESP Child SA accepted: {login.ChildSaAccepted}"));
                if (login.AssignedIp is not null)
                    log(Loc.T($"IP interne attribuée : {login.AssignedIp}", $"Internal IP assigned: {login.AssignedIp}"));
                log(Loc.T("DNS fourni par le FortiGate : ", "DNS provided by the FortiGate: ") +
                    (login.DnsServers is { Count: > 0 } d ? string.Join(", ", d) : Loc.T("aucun", "none")) +
                    (login.DnsDomain is { } dom ? Loc.T($", domaine {dom}", $", domain {dom}") : ""));

                if (login.ChildSaBody is null || login.AssignedIp is null)
                    return;

                var child = IkeChildSa.Derive(keys, nonceI, parsed.ResponderNonce, login.ChildSaBody, login.ChildSpi, espSuite);
                log(Loc.T($"Child SA : SPI répondeur 0x{child.ResponderSpi:X8}, SPI entrant 0x{login.ChildSpi:X8}",
                          $"Child SA: responder SPI 0x{child.ResponderSpi:X8}, inbound SPI 0x{login.ChildSpi:X8}"));
                try
                {
                    log(Loc.T("Liste split tunnel (Config Mode) : ", "Split tunnel list (Config Mode): ") +
                        (login.SplitSubnets is { Count: > 0 } ? string.Join(", ", login.SplitSubnets) : Loc.T("aucune", "none")));
                    var plan = RoutePlanner.Plan(login.AcceptedSubnets, login.SplitSubnets, saInit.Address, out string? routeError,
                                   requested: subnets, localNetworks: RoutePlanner.LocalNetworks())
                               ?? throw new InvalidOperationException(routeError);
                    var routes = plan.Routes;
                    log(Loc.T($"Routes retenues : {string.Join(", ", routes)} ({plan.Source})", $"Routes kept: {string.Join(", ", routes)} ({plan.Source})"));
                    foreach (var w in plan.Warnings) log($"⚠ {w}");
                    if (plan.FullTunnel)
                    {
                        // Le test ne pose pas de tunnel complet : il ne détourne pas tout le trafic du PC pendant 60 s
                        log($"⚠ {RoutePlanner.FullTunnelWarning}. {RoutePlanner.FullTunnelAdvice}");
                        log(Loc.T("Test du tunnel sauté en tunnel complet : la connexion normale, elle, fonctionne.",
                                  "Tunnel test skipped for a full tunnel: a normal connection works."));
                        return;
                    }
                    IPAddress.TryParse(login.AssignedIp, out var tunnelIp);
                    if (RoutePlanner.CheckAssignedIp(tunnelIp, saInit.Address, RoutePlanner.ActiveAddresses(),
                            TunnelRegistry.Others(profile.Id)) is { } ipError)
                        throw new InvalidOperationException(ipError);

                    // Tunnel actif 60 s : pinguer une machine du réseau distant pendant ce temps
                    await RunTunnelForAsync(start.Channel, new EspSession(child),
                        tunnelIp!, routes, log, TunnelSeconds);
                }
                finally
                {
                    // Fermeture propre côté FortiGate, même en cas d'erreur : évite les SA orphelines
                    log(Loc.T("Fermeture IKE : ", "IKE shutdown: ") + await IkeLogin.SendDeleteAsync(start.Channel, login, saInit, keys));
                    IkeChildSa.Wipe(child);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pwd);
            }
        }
        catch (Exception ex)
        {
            log(Loc.T($"Erreur IKE : {ex.Message}", $"IKE error: {ex.Message}"));
        }
        finally
        {
            if (psk is not null)
                CryptographicOperations.ZeroMemory(psk);
            if (suppliedPassword is not null)
                CryptographicOperations.ZeroMemory(suppliedPassword);   // déjà effacé si utilisé ; sinon (échec précoce) effacé ici
            if (keys is not null)
                IkeKeyDerivation.Wipe(keys);
            channel?.Dispose();
        }
    }

    private static async Task RunTunnelForAsync(
        IkeChannel channel, EspSession esp,
        IPAddress tunnelIp, IReadOnlyList<Ipv4Subnet> remoteSubnets, Action<string> log, int seconds)
    {
        using var tun = TunDevice.Open();
        log(Loc.T("Adaptateur WinTun créé", "WinTun adapter created"));

        string? error = await NetworkConfigurator.ConfigureAsync(tun.Name, tunnelIp, remoteSubnets);
        if (error is not null)
        {
            log(Loc.T($"Configuration réseau échouée : {error}", $"Network configuration failed: {error}"));
            return;
        }
        log(Loc.T($"Tunnel actif : IP {tunnelIp}, routes {string.Join(", ", remoteSubnets)} ({seconds} s, {channel.Description})",
                  $"Tunnel active: IP {tunnelIp}, routes {string.Join(", ", remoteSubnets)} ({seconds} s, {channel.Description})"));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        var outTask = OutboundAsync(tun, channel, esp, log, cts.Token);
        var inTask = InboundAsync(tun, channel, esp, log, cts.Token);
        await Task.WhenAll(outTask, inTask);
    }

    // WinTun -> ESP -> UDP 4500 / TCP
    private static async Task OutboundAsync(
        ITunDevice tun, IkeChannel channel, EspSession esp, Action<string> log, CancellationToken ct)
    {
        int sent = 0;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                byte[]? ip = tun.Receive(200);
                if (ip is null)
                {
                    await Task.Delay(2, ct);
                    continue;
                }
                if (ip.Length < 20 || (ip[0] >> 4) != 4)
                    continue;   // IPv6 et autres : non transportés

                // L'ESP part brut (sans marqueur non-ESP) : le canal ajoute seulement son encapsulation
                try
                {
                    channel.SendEsp(esp.Encrypt(ip));
                    sent++;
                }
                catch (PacketTooLargeException) { }   // trop grand pour une trame TCP : ce paquet seulement
            }
        }
        catch (OperationCanceledException) { }
        catch (System.IO.IOException ex) { log(Loc.T($"Envoi interrompu : {ex.Message}", $"Sending interrupted: {ex.Message}")); }
        log(Loc.T($"Paquets chiffrés envoyés : {sent}", $"Encrypted packets sent: {sent}"));
    }

    // UDP 4500 / TCP -> ESP -> WinTun
    private static async Task InboundAsync(
        ITunDevice tun, IkeChannel channel, EspSession esp, Action<string> log, CancellationToken ct)
    {
        int received = 0, injected = 0, keepalives = 0, ikeMessages = 0;
        try
        {
            while (true)
            {
                var p = await channel.ReceiveAsync(ct);
                received++;

                if (p.Kind == IkePacketKind.Keepalive)
                {
                    keepalives++;
                    continue;
                }

                // Message IKE (DPD, Delete...), pas de l'ESP
                if (p.Kind == IkePacketKind.Ike)
                {
                    ikeMessages++;
                    if (p.Data.Length >= 20)
                        log(Loc.T($"Message IKE reçu pendant le tunnel : échange {p.Data[18]}, flags 0x{p.Data[19]:X2}",
                                  $"IKE message received during the tunnel: exchange {p.Data[18]}, flags 0x{p.Data[19]:X2}"));
                    continue;
                }

                byte[]? ip = esp.Decrypt(p.Data);
                if (ip is null)
                    continue;

                tun.Send(ip);
                injected++;
            }
        }
        catch (OperationCanceledException) { }
        catch (System.IO.IOException ex) { log(Loc.T($"Réception interrompue : {ex.Message}", $"Receiving interrupted: {ex.Message}")); }
        log(Loc.T($"Paquets reçus du FortiGate : {received} (keepalives {keepalives}, IKE {ikeMessages}), " +
                  $"ESP valides et injectés : {injected}",
                  $"Packets received from the FortiGate: {received} (keepalives {keepalives}, IKE {ikeMessages}), " +
                  $"valid ESP injected: {injected}"));
        log(Loc.T($"Rejets ESP : SPI {esp.RejectedSpi}, ICV {esp.RejectedIcv}, rejeu {esp.RejectedReplay}, " +
                  $"format {esp.RejectedFormat}, padding {esp.RejectedPadding}",
                  $"ESP rejects: SPI {esp.RejectedSpi}, ICV {esp.RejectedIcv}, replay {esp.RejectedReplay}, " +
                  $"format {esp.RejectedFormat}, padding {esp.RejectedPadding}"));
        log(Loc.T($"SPI entrant : reçu 0x{esp.LastSpiSeen:X8}, attendu 0x{esp.ExpectedSpi:X8}",
                  $"Inbound SPI: received 0x{esp.LastSpiSeen:X8}, expected 0x{esp.ExpectedSpi:X8}"));
    }
}
