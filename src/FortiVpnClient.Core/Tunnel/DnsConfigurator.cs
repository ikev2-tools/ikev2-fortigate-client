using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Platform;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Core.Tunnel;

// DNS du FortiGate posé sur l'interface du tunnel, et seulement sur elle :
//  - Windows : serveurs DNS (et suffixe) de l'adaptateur FortiVpnClient ;
//  - Linux : systemd-resolved (resolvectl), DNS propre à l'interface fortivpn0.
// Le DNS de la connexion Internet n'est jamais modifié : tout disparaît avec l'interface à la déconnexion.
// Valeurs typées (IPAddress) ou vérifiées (nom DNS : lettres, chiffres, tirets, points) avant d'entrer
// dans une commande.
public static class DnsConfigurator
{
    private static readonly string[] ResolvectlLocations = { "/usr/bin/resolvectl", "/bin/resolvectl" };

    // Serveurs utilisables : ceux qui passent par le tunnel. Un DNS hors des routes (souvent un DNS public
    // donné par défaut par le FortiGate) ne connaît pas les noms internes : inutile de le poser.
    public static List<IPAddress> Reachable(IReadOnlyList<IPAddress> servers, IReadOnlyList<Ipv4Subnet> routes) =>
        servers.Where(ip => routes.Any(r => r.Contains(ip))).ToList();

    // Domaine de routage « tout » (systemd-resolved) : en tunnel complet, toutes les requêtes DNS vont au DNS du VPN
    public const string RouteAllDomain = "~.";

    // Arguments de « resolvectl domain » : domaine de recherche du FortiGate, plus « ~. » en tunnel complet
    // (sinon systemd-resolved continuerait d'envoyer les noms hors du domaine du site au DNS de la box).
    // Une seule commande : chaque appel remplace la liste de l'interface. null = rien à poser.
    public static string[]? LinuxDomainArgs(string device, string? domain, bool fullTunnel)
    {
        var args = new List<string> { "domain", device };
        if (domain is not null) args.Add(domain);
        if (fullTunnel) args.Add(RouteAllDomain);
        return args.Count > 2 ? args.ToArray() : null;
    }

    // Renvoie null si tout va bien, sinon le message d'erreur (non bloquant : le tunnel fonctionne sans).
    // fullTunnel : tout l'IPv4 passe par le site ; le DNS du VPN doit alors être celui utilisé pour TOUS les noms.
    public static async Task<string?> ApplyAsync(string device, IReadOnlyList<IPAddress> servers, string? domain, bool fullTunnel = false)
    {
        if (servers.Count == 0) return null;
        if (!NetworkConfigurator.IsSafeName(device)) return Loc.T($"Nom d'interface inattendu : {device}", $"Unexpected interface name: {device}");
        if (domain is not null && !IkeLogin.IsDnsName(domain)) domain = null;

        if (OperatingSystem.IsWindows())
        {
            string list = string.Join(",", servers.Select(s => $"'{s}'"));
            string suffix = domain is null ? "" :
                $"Set-DnsClient -InterfaceAlias '{device}' -ConnectionSpecificSuffix '{domain}' -RegisterThisConnectionsAddress $false\n";
            // Tunnel complet : métrique d'interface la plus basse (adaptateur du VPN seulement, ActiveStore : rien de
            // conservé au redémarrage) pour que Windows interroge d'abord le DNS du VPN. Les routes du tunnel (/1)
            // sont déjà plus précises que la route par défaut : la métrique ne change que l'ordre des DNS.
            string metric = fullTunnel
                ? $"Set-NetIPInterface -InterfaceAlias '{device}' -AddressFamily IPv4 -InterfaceMetric 1 -PolicyStore ActiveStore -ErrorAction SilentlyContinue\n"
                : "";
            var (code, output) = await PowerShellRunner.RunAsync($@"
$ErrorActionPreference = 'Stop'
Set-DnsClientServerAddress -InterfaceAlias '{device}' -ServerAddresses @({list})
{suffix}{metric}Clear-DnsClientCache");
            return code == 0 ? null : output.Trim();
        }

        if (OperatingSystem.IsLinux())
        {
            string? resolvectl = ResolvectlLocations.FirstOrDefault(File.Exists);
            if (resolvectl is null)
                return Loc.T("systemd-resolved absent (resolvectl introuvable) : DNS du VPN non configuré",
                             "systemd-resolved missing (resolvectl not found): VPN DNS not configured");

            var commands = new List<string[]>
            {
                new[] { "dns", device }.Concat(servers.Select(s => s.ToString())).ToArray()
            };
            if (LinuxDomainArgs(device, domain, fullTunnel) is { } domainArgs)
                commands.Add(domainArgs);
            commands.Add(new[] { "flush-caches" });

            foreach (var args in commands)
            {
                var (code, output) = await ProcessRunner.RunAsync(resolvectl, args);
                if (code != 0)
                    return Loc.T($"resolvectl {string.Join(' ', args)} : {output.Trim()}", $"resolvectl {string.Join(' ', args)}: {output.Trim()}");
            }
            return null;
        }
        return null;
    }

    // Avant la suppression de l'interface : réglages retirés et cache vidé (sinon des réponses du DNS
    // interne resteraient quelques minutes en cache)
    public static async Task RevertAsync(string device)
    {
        if (!NetworkConfigurator.IsSafeName(device)) return;
        await RevertCoreAsync(device);
    }

    private static async Task RevertCoreAsync(string device)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                await PowerShellRunner.RunAsync($@"
Set-DnsClientServerAddress -InterfaceAlias '{device}' -ResetServerAddresses -ErrorAction SilentlyContinue
Set-DnsClient -InterfaceAlias '{device}' -ConnectionSpecificSuffix '' -ErrorAction SilentlyContinue
Clear-DnsClientCache");
            }
            else if (OperatingSystem.IsLinux())
            {
                string? resolvectl = ResolvectlLocations.FirstOrDefault(File.Exists);
                if (resolvectl is null) return;
                await ProcessRunner.RunAsync(resolvectl, new[] { "revert", device });
                await ProcessRunner.RunAsync(resolvectl, new[] { "flush-caches" });
            }
        }
        catch (Exception) { /* l'interface disparaît de toute façon */ }
    }
}
