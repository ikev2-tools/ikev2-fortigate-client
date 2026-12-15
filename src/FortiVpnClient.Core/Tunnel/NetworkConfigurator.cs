using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Platform;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Core.Tunnel;

// Route /32 de l'adresse du FortiGate posée sur la carte physique en tunnel complet (à retirer à la déconnexion).
// Windows : InterfaceIndex + passerelle ; Linux : Device + passerelle.
public sealed record ServerRoute(IPAddress Server, IPAddress Gateway, string Device, int InterfaceIndex);

// Configuration de l'interface du tunnel (IP interne et routes des réseaux distants).
// Toutes les valeurs sont typées (IPAddress, Ipv4Subnet) : aucune saisie libre n'entre dans les commandes.
public static class NetworkConfigurator
{
    // Une interface par connexion active
    public const string AdapterName = "FortiVpnClient";   // Windows (WinTun)
    public const string LinuxDevicePrefix = "fortivpn";    // Linux : fortivpn0, fortivpn1...
    public const string LinuxDevicePattern = "fortivpn%d"; // numéro libre choisi par le noyau
    public const int TunnelMtu = 1400;                    // marge pour ESP + UDP/TCP + IP : évite la fragmentation
    public const int LinuxMtu = TunnelMtu;

    // Interfaces créées par l'application (toutes connexions confondues)
    public static bool IsOurDevice(string name) => OperatingSystem.IsWindows()
        ? name == AdapterName || name.StartsWith(AdapterName + " ", StringComparison.Ordinal)
        : name.StartsWith(LinuxDevicePrefix, StringComparison.Ordinal);

    // Nom d'interface sûr pour une commande : uniquement ceux que l'application crée
    public static bool IsSafeName(string name) =>
        IsOurDevice(name) && name.All(c => char.IsAsciiLetterOrDigit(c) || c == ' ');

    // Renvoie null si tout va bien, sinon le message d'erreur
    public static Task<string?> ConfigureAsync(string device, IPAddress tunnelIp, IReadOnlyList<Ipv4Subnet> remoteSubnets)
    {
        if (tunnelIp.AddressFamily != AddressFamily.InterNetwork)
            return Task.FromResult<string?>(Loc.T("IP interne non IPv4", "Internal IP is not IPv4"));
        if (!IsSafeName(device))
            return Task.FromResult<string?>(Loc.T($"Nom d'interface inattendu : {device}", $"Unexpected interface name: {device}"));
        if (OperatingSystem.IsWindows()) return ConfigureWindowsAsync(device, tunnelIp, remoteSubnets);
        if (OperatingSystem.IsLinux()) return ConfigureLinuxAsync(device, tunnelIp, remoteSubnets);
        return Task.FromResult<string?>(Loc.T("Système non pris en charge", "Unsupported operating system"));
    }

    // Windows : IP /32 et une route par réseau distant, en ActiveStore (rien n'est conservé après un
    // redémarrage). On retire d'abord cette IP de tout adaptateur inactif (session précédente mal fermée,
    // ou adaptateur FortiClient qui garde la dernière IP du pool : sinon erreur 5010 « L'objet existe déjà ») ;
    // si un adaptateur actif la tient (autre VPN, y compris une autre connexion de l'application), refus.
    // Puis les IP de l'interface courante sont retirées, enfin on pose la nouvelle.
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static async Task<string?> ConfigureWindowsAsync(string device, IPAddress tunnelIp, IReadOnlyList<Ipv4Subnet> remoteSubnets)
    {
        await Task.Delay(1500);   // laisse Windows enregistrer l'interface

        string routes = string.Concat(remoteSubnets.Select(s =>
            $"New-NetRoute -DestinationPrefix {s} -InterfaceAlias '{device}' -NextHop 0.0.0.0 -RouteMetric 1 -PolicyStore ActiveStore | Out-Null\n"));

        // Modèle sans accolades littérales (évite tout conflit avec l'interpolation) : jetons remplacés ensuite.
        // Les valeurs sont typées/validées (IPAddress, device vérifié par IsSafeName) : aucune injection possible.
        // Messages d'erreur dans la langue de l'application (sans guillemets doubles : ils sont dans une chaîne PowerShell)
        string errBusy = Loc.T($"Adresse {tunnelIp} deja utilisee par l'interface active '$busy' (autre VPN connecte ?)",
                               $"Address {tunnelIp} is already used by the active interface '$busy' (another VPN connected?)");
        string errNotSet = Loc.T($"Adresse du tunnel non appliquee sur {device}", $"Tunnel address not applied on {device}");

        string script = WindowsConfigTemplate
            .Replace("%ERR_BUSY%", errBusy)
            .Replace("%ERR_NOTSET%", errNotSet)
            .Replace("%MTU%", TunnelMtu.ToString())
            .Replace("%DEVICE%", device)
            .Replace("%IP%", tunnelIp.ToString())
            .Replace("%ROUTES%", routes);

        var (code, output) = await PowerShellRunner.RunAsync(script);
        return code == 0 ? null : output.Trim();
    }

    private const string WindowsConfigTemplate = @"
$ErrorActionPreference = 'Stop'
# Retire cette IP seulement des adaptateurs INACTIFS (session précédente mal fermée, ou adaptateur de FortiClient
# qui garde la dernière IP du pool après déconnexion). Un adaptateur actif (Up) qui l'utilise, y compris une autre
# connexion FortiVpnClient, est un vrai conflit : on ne le touche jamais.
$busy = $null
foreach ($c in @(Get-NetIPAddress -IPAddress %IP% -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object InterfaceAlias -ne '%DEVICE%')) {
    $a = Get-NetAdapter -InterfaceIndex $c.InterfaceIndex -IncludeHidden -ErrorAction SilentlyContinue
    if (-not $a -or $a.Status -ne 'Up') {
        $c | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    } else { $busy = $c.InterfaceAlias }
}
if ($busy) { throw ""%ERR_BUSY%"" }
# MTU du tunnel : laisse la place aux en-têtes ESP (sinon fragmentation, bloquée par certains réseaux)
Set-NetIPInterface -InterfaceAlias '%DEVICE%' -AddressFamily IPv4 -NlMtuBytes %MTU% -PolicyStore ActiveStore -ErrorAction SilentlyContinue
# Retire les IP déjà présentes sur notre interface
Get-NetIPAddress -InterfaceAlias '%DEVICE%' -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
# Pose l'IP du tunnel ; tolère « existe déjà » si elle est bien présente au final
New-NetIPAddress -InterfaceAlias '%DEVICE%' -IPAddress %IP% -PrefixLength 32 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null
if (-not (Get-NetIPAddress -InterfaceAlias '%DEVICE%' -IPAddress %IP% -AddressFamily IPv4 -ErrorAction SilentlyContinue)) { throw ""%ERR_NOTSET%"" }
%ROUTES%";

    // ------------------------------------------------------------ route de l'adresse du FortiGate (tunnel complet)

    // Tunnel complet : avant de poser 0.0.0.0/1 + 128.0.0.0/1 sur le tunnel, l'adresse du FortiGate reçoit une
    // route /32 par la passerelle qu'elle utilise maintenant, sinon l'IKE et l'ESP (UDP 500/4500 ou TCP)
    // partiraient dans le tunnel lui-même. Cette route est sur la carte physique : elle ne disparaît pas avec
    // l'interface du tunnel, il faut la retirer à la déconnexion (RemoveServerRouteAsync).
    // Renvoie la route posée (null si le FortiGate est sur le réseau local : rien à poser), ou l'erreur.
    public static async Task<(ServerRoute? Route, string? Error)> AddServerRouteAsync(IPAddress server)
    {
        if (server.AddressFamily != AddressFamily.InterNetwork)
            return (null, null);   // FortiGate joint en IPv6 : le tunnel (IPv4) ne le capte pas
        try
        {
            if (OperatingSystem.IsWindows()) return await AddServerRouteWindowsAsync(server);
            if (OperatingSystem.IsLinux()) return await AddServerRouteLinuxAsync(server);
            return (null, Loc.T("Système non pris en charge", "Unsupported operating system"));
        }
        catch (Exception ex)
        {
            return (null, ex.Message);
        }
    }

    // Sans erreur remontée : appelée pendant le démontage
    public static async Task RemoveServerRouteAsync(ServerRoute route)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                string script = WindowsRemoveServerRouteTemplate
                    .Replace("%SERVER%", route.Server.ToString())
                    .Replace("%IFINDEX%", route.InterfaceIndex.ToString(System.Globalization.CultureInfo.InvariantCulture))
                    .Replace("%GATEWAY%", route.Gateway.ToString());
                await PowerShellRunner.RunAsync(script);
            }
            else if (OperatingSystem.IsLinux() && IsSafeLinuxInterface(route.Device))
            {
                await ProcessRunner.RunAsync(ProcessRunner.FindIpCommand(),
                    new[] { "route", "del", $"{route.Server}/32", "via", route.Gateway.ToString(), "dev", route.Device });
            }
        }
        catch (Exception) { /* route laissée : même chemin que sans VPN, disparaît au redémarrage */ }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static async Task<(ServerRoute?, string?)> AddServerRouteWindowsAsync(IPAddress server)
    {
        string errNoRoute = Loc.T($"Aucune route vers le FortiGate {server}", $"No route to the FortiGate {server}");
        string errOurs = Loc.T($"La route vers le FortiGate {server} passe deja par un tunnel FortiVpnClient",
                               $"The route to the FortiGate {server} already goes through a FortiVpnClient tunnel");
        string script = WindowsServerRouteTemplate
            .Replace("%ERR_NOROUTE%", errNoRoute)
            .Replace("%ERR_OURS%", errOurs)
            .Replace("%ADAPTER%", AdapterName)
            .Replace("%SERVER%", server.ToString());
        var (code, output) = await PowerShellRunner.RunAsync(script);
        if (code != 0)
            return (null, output.Trim());
        return ParseWindowsServerRoute(server, output, out var route) ? (route, null)
            : (null, Loc.T($"Route vers le FortiGate non posée : {output.Trim()}", $"Route to the FortiGate not set: {output.Trim()}"));
    }

    // Sortie du script : « ONLINK » (FortiGate sur le réseau local) ou « ROUTE <index> <passerelle> »
    public static bool ParseWindowsServerRoute(IPAddress server, string output, out ServerRoute? route)
    {
        route = null;
        foreach (var raw in output.Split('\n'))
        {
            var parts = raw.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 1 && parts[0] == "ONLINK")
                return true;
            if (parts.Length == 3 && parts[0] == "ROUTE"
                && int.TryParse(parts[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int index) && index > 0
                && IPAddress.TryParse(parts[2], out var gw) && gw.AddressFamily == AddressFamily.InterNetwork)
            {
                route = new ServerRoute(server, gw, "", index);
                return true;
            }
        }
        return false;
    }

    // Meilleure route actuelle vers le FortiGate (avant la pose des routes du tunnel) ; si elle passe par une
    // passerelle, la même route en /32. Une ancienne route /32 identique (session mal fermée) est remplacée.
    private const string WindowsServerRouteTemplate = @"
$ErrorActionPreference = 'Stop'
$r = @(Find-NetRoute -RemoteIPAddress '%SERVER%' | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' }) | Select-Object -First 1
if (-not $r) { throw ""%ERR_NOROUTE%"" }
if ($r.InterfaceAlias -like '%ADAPTER%*') { throw ""%ERR_OURS%"" }
if ($r.NextHop -eq '0.0.0.0') { 'ONLINK'; exit 0 }
$idx = $r.InterfaceIndex
$gw = $r.NextHop
Get-NetRoute -DestinationPrefix '%SERVER%/32' -InterfaceIndex $idx -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
    Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
New-NetRoute -DestinationPrefix '%SERVER%/32' -InterfaceIndex $idx -NextHop $gw -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
""ROUTE $idx $gw""";

    private const string WindowsRemoveServerRouteTemplate = @"
Remove-NetRoute -DestinationPrefix '%SERVER%/32' -InterfaceIndex %IFINDEX% -NextHop '%GATEWAY%' -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue";

    private static async Task<(ServerRoute?, string?)> AddServerRouteLinuxAsync(IPAddress server)
    {
        string ip = ProcessRunner.FindIpCommand();
        var (code, output) = await ProcessRunner.RunAsync(ip, new[] { "-4", "route", "get", server.ToString() });
        if (code != 0)
            return (null, $"ip -4 route get {server} : {output.Trim()}");
        var parsed = ParseLinuxRouteGet(output);
        if (parsed is null)
            return (null, Loc.T($"Route vers le FortiGate illisible : {output.Trim()}", $"Unreadable route to the FortiGate: {output.Trim()}"));
        var (gateway, device) = parsed.Value;
        if (IsOurDevice(device))
            return (null, Loc.T($"La route vers le FortiGate {server} passe déjà par un tunnel ({device})",
                                $"The route to the FortiGate {server} already goes through a tunnel ({device})"));
        if (gateway is null)
            return (null, null);   // FortiGate sur le réseau local : sa route directe est plus précise que le tunnel

        string[] args = { "route", "replace", $"{server}/32", "via", gateway.ToString(), "dev", device };
        (code, output) = await ProcessRunner.RunAsync(ip, args);
        if (code != 0)
            return (null, $"ip {string.Join(' ', args)} : {output.Trim()}");
        return (new ServerRoute(server, gateway, device, 0), null);
    }

    // Sortie de « ip -4 route get <adresse> », par exemple :
    //   203.0.113.10 via 192.168.1.1 dev wlp2s0 src 192.168.1.20 uid 0
    //   192.168.1.5 dev eth0 src 192.168.1.20 uid 0        (sur le réseau local : pas de passerelle)
    // Renvoie la passerelle (null si directe) et l'interface, ou null si la sortie est inattendue
    // (route « unreachable », « blackhole », « local », nom d'interface douteux...).
    public static (IPAddress? Gateway, string Device)? ParseLinuxRouteGet(string output)
    {
        string? line = output.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0);
        if (line is null) return null;
        var tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0 || !IPAddress.TryParse(tokens[0], out _))
            return null;   // commence par un type de route (local, unreachable, blackhole, prohibit...)

        IPAddress? gateway = null;
        string? device = null;
        for (int i = 1; i < tokens.Length - 1; i++)
        {
            if (tokens[i] == "via" && gateway is null)
            {
                if (!IPAddress.TryParse(tokens[i + 1], out var gw) || gw.AddressFamily != AddressFamily.InterNetwork)
                    return null;
                gateway = gw;
                i++;
            }
            else if (tokens[i] == "dev" && device is null)
            {
                device = tokens[i + 1];
                i++;
            }
        }
        if (device is null || !IsSafeLinuxInterface(device))
            return null;
        return (gateway, device);
    }

    // Nom d'interface Linux (15 caractères au plus) : lettres, chiffres, « _ », « . », « - », jamais en tête
    public static bool IsSafeLinuxInterface(string name) =>
        name.Length is > 0 and <= 15 && name[0] != '-' && name[0] != '.'
        && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-');

    // Linux : commande « ip » (iproute2), lancée sans shell, arguments un par un. L'interface TUN n'est pas
    // persistante : IP et routes disparaissent avec elle à la déconnexion.
    private static async Task<string?> ConfigureLinuxAsync(string device, IPAddress tunnelIp, IReadOnlyList<Ipv4Subnet> remoteSubnets)
    {
        var commands = new List<string[]>
        {
            new[] { "link", "set", "dev", device, "mtu", LinuxMtu.ToString(), "up" },
            new[] { "addr", "replace", $"{tunnelIp}/32", "dev", device }
        };
        commands.AddRange(remoteSubnets.Select(s => new[] { "route", "replace", s.ToString(), "dev", device }));

        foreach (var args in commands)
        {
            var (code, output) = await ProcessRunner.RunAsync(ProcessRunner.FindIpCommand(), args);
            if (code != 0)
                return $"ip {string.Join(' ', args)} : {output.Trim()}";
        }
        return null;
    }
}
