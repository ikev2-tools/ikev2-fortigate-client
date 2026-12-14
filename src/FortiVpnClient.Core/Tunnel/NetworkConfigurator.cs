using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Platform;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Core.Tunnel;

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
