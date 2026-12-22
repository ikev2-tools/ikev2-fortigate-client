using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Core.Tunnel;

public sealed record RoutePlan(IReadOnlyList<Ipv4Subnet> Routes, string Source, IReadOnlyList<string> Warnings,
    IReadOnlyList<string> VpnConflicts,    // réseaux laissés à une autre connexion active
    bool FullTunnel = false,               // tout le trafic IPv4 passe par le tunnel (0.0.0.0/1 + 128.0.0.0/1)
    IReadOnlyList<string>? InfrastructureWarnings = null);   // routes qui contiennent la passerelle ou le DNS du PC

// Passerelles et serveurs DNS IPv4 configurés sur les cartes actives de ce PC (hors adaptateurs du VPN)
public sealed record LocalServices(IReadOnlyList<IPAddress> Gateways, IReadOnlyList<IPAddress> DnsServers);

// Choisit les routes à poser après la connexion, dans cet ordre :
//  1. les réseaux ACCORDÉS par le FortiGate (TSr de sa réponse), s'ils sont précis ;
//  2. sinon (TSr = tout, cas d'un FortiGate qui ne réduit pas), sa liste split tunnel envoyée en
//     Config Mode (INTERNAL_IP4_SUBNET), si elle est précise ;
//  3. sinon les « Réseaux distants » du profil, s'il y en a (ceux compris dans ce que le FortiGate accorde) ;
//  4. sinon, si le FortiGate accorde tout (0.0.0.0/0) : TUNNEL COMPLET, comme FortiClient. Tout le trafic IPv4
//     passe par le site : routes 0.0.0.0/1 + 128.0.0.0/1, plus précises que la route par défaut (laissée en
//     place). L'adresse du FortiGate garde une route /32 par la passerelle d'origine (posée à part :
//     NetworkConfigurator.AddServerRouteAsync) pour que l'IKE et l'ESP ne bouclent pas dans le tunnel.
//     Les réseaux locaux (box, imprimante) restent joignables par leurs routes plus précises. Refusé si une
//     autre connexion est active (ses routes et son FortiGate passeraient dans ce tunnel).
// Garde-fous (cas 1 à 3) : jamais plus que ce qui a été demandé dans le profil, jamais les plages spéciales,
// jamais l'IP du FortiGate, espace total plafonné. Chevauchement avec un réseau local : avertissement.
public static class RoutePlanner
{
    // En dessous de /8, on considère que c'est (presque) tout Internet
    public const int MinPrefixLength = 8;
    // Plafond de l'espace routé : l'équivalent d'un /8 (16,7 millions d'adresses)
    public const ulong MaxTotalAddresses = 1UL << 24;
    // Plafond du nombre de routes posées
    public const int MaxRoutes = 256;

    // Tunnel complet : les deux moitiés de l'espace IPv4, plus précises que la route par défaut (0.0.0.0/0)
    public static readonly IReadOnlyList<Ipv4Subnet> FullTunnelRoutes = new[]
    {
        new Ipv4Subnet(0x00000000, 1),
        new Ipv4Subnet(0x80000000, 1),
    };

    // Avertissement affiché à chaque connexion en tunnel complet (cause + « À faire »)
    public static string FullTunnelWarning => Loc.T(
        "le FortiGate n'envoie pas de liste split tunnel : tout le trafic Internet IPv4 de ce PC passe par le site pendant la connexion ; " +
        "l'IPv6 n'est pas concerné (il continue de sortir directement par ta connexion Internet)",
        "the FortiGate sends no split-tunnel list: all IPv4 Internet traffic from this PC goes through the site while connected; " +
        "IPv6 is not covered (it still goes out directly through your Internet connection)");
    public static string FullTunnelAdvice => Loc.T(
        "Pour ne router que certains réseaux, renseigne « Réseaux distants » dans le profil.",
        "To route only some networks, fill in \"Remote networks\" in the profile.");

    // Plages qui ne doivent jamais passer dans le tunnel
    private static readonly Ipv4Subnet[] Reserved =
    {
        new(0x00000000, 8),    // 0.0.0.0/8 « ce réseau »
        new(0x7F000000, 8),    // 127.0.0.0/8 boucle locale
        new(0xA9FE0000, 16),   // 169.254.0.0/16 lien local
        new(0xE0000000, 4),    // 224.0.0.0/4 multicast
        new(0xF0000000, 4),    // 240.0.0.0/4 réservé + diffusion
    };

    // Adresse dans une plage spéciale (jamais une source ou une destination légitime du tunnel)
    public static bool IsReserved(uint address)
    {
        foreach (var r in Reserved)
            if ((address & r.Mask) == r.Network)
                return true;
        return false;
    }

    // localServices : passerelles et serveurs DNS configurés sur ce PC (LocalServicesNow()). Une route du site
    // qui en contient un est signalée nommément (InfrastructureWarnings) sans être refusée : refuser casserait des
    // installations légitimes (DNS interne du site aussi configuré localement, plages qui se recouvrent), mais
    // l'utilisateur doit savoir que sa box ou son DNS habituel sont détournés vers le site.
    public static RoutePlan? Plan(
        IReadOnlyList<Ipv4Subnet>? acceptedTs, IReadOnlyList<Ipv4Subnet>? splitSubnets,
        IPAddress server, out string? error,
        IReadOnlyList<Ipv4Subnet>? requested = null,
        IReadOnlyList<Ipv4Subnet>? localNetworks = null,
        IReadOnlyList<TunnelClaim>? otherTunnels = null,
        LocalServices? localServices = null)
    {
        error = null;
        if (acceptedTs is null || acceptedTs.Count == 0)
        {
            error = Loc.T("le FortiGate n'a accordé aucun réseau distant", "the FortiGate granted no remote network");
            return null;
        }

        IReadOnlyList<Ipv4Subnet> routes;
        string source;
        if (!acceptedTs.Any(IsTooWide))
        {
            routes = acceptedTs;
            source = Loc.T("réseaux accordés par le FortiGate", "networks granted by the FortiGate");
        }
        else if (splitSubnets is { Count: > 0 } && !splitSubnets.Any(IsTooWide))
        {
            routes = splitSubnets;
            source = Loc.T("liste split tunnel du FortiGate", "FortiGate split-tunnel list");
        }
        else if (requested is { Count: > 0 })
        {
            // Très grand réseau accordé sans liste précise : on route exactement les réseaux du profil qui en font partie
            routes = requested.Where(q => acceptedTs.Any(a => a.Network <= q.Network && q.Broadcast <= a.Broadcast)).ToList();
            if (routes.Count == 0)
            {
                error = Loc.T($"les réseaux distants du profil ({string.Join(", ", requested)}) ne font pas partie des réseaux accordés par le FortiGate ({string.Join(", ", acceptedTs)}) : refusé",
                    $"the profile's remote networks ({string.Join(", ", requested)}) are not part of the networks granted by the FortiGate ({string.Join(", ", acceptedTs)}): refused");
                return null;
            }
            source = Loc.T("réseaux distants du profil", "profile's remote networks");
        }
        else if (CoversEverything(acceptedTs))
        {
            return PlanFullTunnel(otherTunnels, out error);
        }
        else
        {
            var wide = acceptedTs.First(IsTooWide);
            error = Loc.T($"le FortiGate accorde un réseau très large ({wide}) sans liste split tunnel : refusé",
                $"the FortiGate grants a very wide network ({wide}) without a split-tunnel list: refused");
            return null;
        }

        // Nombre de routes plafonné : une liste démesurée ralentirait la configuration et noierait la table de routage
        if (routes.Count > MaxRoutes)
        {
            error = Loc.T($"le FortiGate accorde {routes.Count} réseaux, plus que le maximum autorisé ({MaxRoutes}) : refusé",
                $"the FortiGate grants {routes.Count} networks, more than the allowed maximum ({MaxRoutes}): refused");
            return null;
        }

        // Jamais plus que ce que le profil demande (si le profil précise des réseaux)
        if (requested is { Count: > 0 })
        {
            var extra = routes.Where(r => !requested.Any(q => q.Network <= r.Network && r.Broadcast <= q.Broadcast)).ToList();
            if (extra.Count > 0)
            {
                error = Loc.T($"le FortiGate accorde plus que les réseaux du profil ({string.Join(", ", extra)}) : refusé",
                    $"the FortiGate grants more than the profile's networks ({string.Join(", ", extra)}): refused");
                return null;
            }
        }

        var reserved = routes.Where(r => Reserved.Any(r.Overlaps)).ToList();
        if (reserved.Count > 0)
        {
            error = Loc.T($"le réseau {reserved[0]} touche une plage réservée (boucle locale, lien local ou multicast) : refusé",
                $"network {reserved[0]} touches a reserved range (loopback, link-local or multicast): refused");
            return null;
        }

        ulong total = routes.Aggregate(0UL, (sum, r) => sum + (1UL << (32 - r.PrefixLength)));
        if (total > MaxTotalAddresses)
        {
            error = Loc.T($"les réseaux accordés couvrent {total:N0} adresses, plus que le maximum autorisé : refusé",
                $"the granted networks cover {total:N0} addresses, more than the allowed maximum: refused");
            return null;
        }

        var coversServer = routes.Where(s => s.Contains(server)).ToList();
        if (coversServer.Count > 0)
        {
            error = Loc.T($"le réseau {coversServer[0]} contient l'adresse du FortiGate : route refusée",
                $"network {coversServer[0]} contains the FortiGate's address: route refused");
            return null;
        }

        var warnings = new List<string>();
        var vpnConflicts = new List<string>();

        // Autres VPN actifs : chaque réseau n'appartient qu'à une connexion, et aucune route ne doit
        // détourner le trafic vers un autre FortiGate (la connexion à ce FortiGate passerait dans notre tunnel)
        if (otherTunnels is { Count: > 0 })
        {
            var through = otherTunnels.FirstOrDefault(t => t.Routes.Any(r => r.Contains(server)));
            if (through is not null)
            {
                error = IsFullTunnel(through.Routes)
                    ? Loc.T($"la connexion « {through.Name} » fait passer tout le trafic par son site (pas de split tunnel) : déconnecte-la d'abord",
                        $"connection \"{through.Name}\" sends all traffic through its site (no split tunnel): disconnect it first")
                    : Loc.T($"l'adresse de ce FortiGate fait partie des réseaux de la connexion « {through.Name} » : déconnecte-la d'abord",
                    $"this FortiGate's address is inside the networks of connection \"{through.Name}\": disconnect it first");
                return null;
            }

            var kept = new List<Ipv4Subnet>();
            foreach (var r in routes)
            {
                var clash = otherTunnels.FirstOrDefault(t => t.Routes.Any(r.Overlaps) || r.Contains(t.Server));
                if (clash is null)
                {
                    kept.Add(r);
                    continue;
                }
                vpnConflicts.Add(Loc.T($"le réseau {r} est déjà utilisé par la connexion « {clash.Name} » : il reste sur celle-ci",
                    $"network {r} is already used by connection \"{clash.Name}\": it stays on that one"));
            }
            if (kept.Count == 0)
            {
                string names = string.Join(", ", otherTunnels.Select(t => Loc.T($"« {t.Name} »", $"\"{t.Name}\"")).Distinct());
                error = Loc.T($"tous les réseaux de cette connexion sont déjà utilisés par {names} : déconnecte-la d'abord",
                    $"all networks of this connection are already used by {names}: disconnect it first");
                return null;
            }
            routes = kept;
        }

        foreach (var local in localNetworks ?? [])
            foreach (var r in routes.Where(r => r.Overlaps(local)))
                warnings.Add(Loc.T(
                    $"le réseau du site {r} chevauche ton réseau local {local} : pendant la connexion, ces adresses vont vers le site et plus vers ta box ou tes appareils locaux",
                    $"the site network {r} overlaps your local network {local}: while connected, these addresses go to the site instead of your router or local devices"));

        var infrastructure = new List<string>();
        foreach (var gw in localServices?.Gateways ?? [])
            foreach (var r in routes.Where(r => r.Contains(gw)))
                infrastructure.Add(Loc.T(
                    $"le réseau du site {r} contient ta passerelle (box) {gw} : pendant la connexion, ce qui vise cette adresse part vers le site",
                    $"the site network {r} contains your gateway (router) {gw}: while connected, traffic to this address goes to the site"));
        foreach (var dns in localServices?.DnsServers ?? [])
            foreach (var r in routes.Where(r => r.Contains(dns)))
                infrastructure.Add(Loc.T(
                    $"le réseau du site {r} contient ton serveur DNS habituel {dns} : pendant la connexion, tes requêtes DNS vers lui passent par le site (qui peut les voir ou y répondre)",
                    $"the site network {r} contains your usual DNS server {dns}: while connected, your DNS queries to it go through the site (which can see or answer them)"));

        return new RoutePlan(routes, source, warnings, vpnConflicts, InfrastructureWarnings: infrastructure);
    }

    // Tunnel complet : jamais en même temps qu'une autre connexion (ses réseaux et son FortiGate passeraient par
    // ce tunnel). Les garde-fous des cas précis ne s'appliquent pas : tout passe par le site, sauf ce que le
    // système route plus précisément (réseaux locaux, boucle locale, multicast et diffusion locale...).
    private static RoutePlan? PlanFullTunnel(IReadOnlyList<TunnelClaim>? otherTunnels, out string? error)
    {
        error = null;
        if (otherTunnels is { Count: > 0 })
        {
            string names = string.Join(", ", otherTunnels.Select(t => Loc.T($"« {t.Name} »", $"\"{t.Name}\"")).Distinct());
            error = Loc.T($"le FortiGate n'envoie pas de liste split tunnel : tout le trafic passerait par ce site alors qu'une autre connexion est active ({names}). Déconnecte {names} d'abord, ou renseigne « Réseaux distants » dans le profil",
                $"the FortiGate sends no split-tunnel list: all traffic would go through this site while another connection is active ({names}). Disconnect {names} first, or fill in \"Remote networks\" in the profile");
            return null;
        }
        return new RoutePlan(FullTunnelRoutes,
            Loc.T("tunnel complet : tout le trafic IPv4, pas de liste split tunnel", "full tunnel: all IPv4 traffic, no split-tunnel list"),
            Array.Empty<string>(), Array.Empty<string>(), FullTunnel: true);
    }

    // Routes d'un tunnel complet (y compris lues dans l'état d'une autre connexion)
    public static bool IsFullTunnel(IReadOnlyList<Ipv4Subnet> routes) => routes.Count > 0 && CoversEverything(routes);

    // Les réseaux couvrent-ils tout l'espace IPv4 (0.0.0.0 à 255.255.255.255) ?
    public static bool CoversEverything(IReadOnlyList<Ipv4Subnet> subnets)
    {
        ulong next = 0;   // première adresse pas encore couverte
        foreach (var s in subnets.OrderBy(s => s.Network))
        {
            if (s.Network > next) return false;
            next = Math.Max(next, (ulong)s.Broadcast + 1);
        }
        return next > uint.MaxValue;
    }

    // L'erreur vient-elle d'une autre connexion active (son nom y figure) ?
    public static bool BlockedByOtherConnection(string error, IReadOnlyList<TunnelClaim> others) =>
        others.Any(t => error.Contains($"« {t.Name} »") || error.Contains($"\"{t.Name}\""));

    // Réseaux IPv4 des cartes réseau actives de ce PC (hors boucle locale et hors adaptateur du VPN)
    public static List<Ipv4Subnet> LocalNetworks()
    {
        var result = new List<Ipv4Subnet>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up
                || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback
                || NetworkConfigurator.IsOurDevice(nic.Name))
                continue;
            foreach (var a in nic.GetIPProperties().UnicastAddresses)
            {
                if (a.Address.AddressFamily != AddressFamily.InterNetwork || a.PrefixLength is < 1 or > 32)
                    continue;
                if (Ipv4Subnet.TryParse($"{a.Address}/{a.PrefixLength}", out var s, out _) && !Reserved.Any(s.Overlaps))
                    result.Add(s);
            }
        }
        return result.Distinct().ToList();
    }

    private static bool IsTooWide(Ipv4Subnet s) => s.PrefixLength < MinPrefixLength;

    // IP interne attribuée par le FortiGate (Config Mode), vérifiée avant d'être posée sur l'interface :
    // adresse IPv4 unicast hors plages spéciales, différente de l'adresse du FortiGate, et libre sur ce PC
    // (ni sur une interface active, ni sur une autre connexion de l'application). Une adresse déjà prise
    // détournerait le trafic de cette interface (ou la configuration la retirerait à l'autre).
    // Renvoie null si l'adresse convient, sinon le message d'erreur.
    // localNetworks : réseaux locaux du PC (LocalNetworks()). Une IP interne DANS l'un d'eux (ex. le réseau de la
    // box) masquerait un voisin du réseau local et rendrait le tunnel ambigu avec lui : refusée.
    public static string? CheckAssignedIp(
        IPAddress? ip, IPAddress server,
        IReadOnlyList<(string Interface, IPAddress Address)>? activeAddresses = null,
        IReadOnlyList<TunnelClaim>? otherTunnels = null,
        IReadOnlyList<Ipv4Subnet>? localNetworks = null)
    {
        if (ip is null || ip.AddressFamily != AddressFamily.InterNetwork)
            return Loc.T($"le FortiGate a attribué une adresse interne qui n'est pas IPv4 ({ip}) : refusé",
                         $"the FortiGate assigned an internal address that is not IPv4 ({ip}): refused");
        if (Reserved.Any(r => r.Contains(ip)))
            return Loc.T($"le FortiGate a attribué une adresse interne spéciale ({ip} : boucle locale, lien local, multicast ou diffusion) : refusé",
                         $"the FortiGate assigned a special internal address ({ip}: loopback, link-local, multicast or broadcast): refused");
        if (ip.Equals(server))
            return Loc.T($"le FortiGate a attribué comme adresse interne sa propre adresse ({ip}) : refusé",
                         $"the FortiGate assigned its own address as the internal address ({ip}): refused");
        var tunnel = otherTunnels?.FirstOrDefault(t => ip.Equals(t.AssignedIp));
        if (tunnel is not null)
            return Loc.T($"l'adresse interne attribuée ({ip}) est déjà celle de la connexion « {tunnel.Name} » : refusé",
                         $"the assigned internal address ({ip}) already belongs to connection \"{tunnel.Name}\": refused");
        foreach (var (name, address) in activeAddresses ?? [])
            if (ip.Equals(address))
                return Loc.T($"l'adresse interne attribuée ({ip}) est déjà utilisée par l'interface active « {name} » de ce PC : refusé",
                             $"the assigned internal address ({ip}) is already used by the active interface \"{name}\" on this PC: refused");
        foreach (var local in localNetworks ?? [])
            if (local.Contains(ip))
                return Loc.T($"l'adresse interne attribuée ({ip}) fait partie de ton réseau local {local} : refusé",
                             $"the assigned internal address ({ip}) is inside your local network {local}: refused");
        return null;
    }

    // Passerelles et serveurs DNS IPv4 des cartes actives (hors boucle locale et hors adaptateurs du VPN).
    // Linux : les DNS sont ceux de /etc/resolv.conf (souvent 127.0.0.53, systemd-resolved : jamais routé).
    public static LocalServices LocalServicesNow()
    {
        var gateways = new List<IPAddress>();
        var dns = new List<IPAddress>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up
                || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback
                || NetworkConfigurator.IsOurDevice(nic.Name))
                continue;
            try
            {
                var props = nic.GetIPProperties();
                foreach (var g in props.GatewayAddresses)
                    if (g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any))
                        gateways.Add(g.Address);
                foreach (var d in props.DnsAddresses)
                    if (d.AddressFamily == AddressFamily.InterNetwork)
                        dns.Add(d);
            }
            catch (Exception ex) when (ex is NetworkInformationException or PlatformNotSupportedException) { }
        }
        return new LocalServices(gateways.Distinct().ToList(), dns.Distinct().ToList());
    }

    // Adresses IPv4 des interfaces actives de ce PC (y compris celles des autres connexions de l'application)
    public static List<(string Interface, IPAddress Address)> ActiveAddresses()
    {
        var result = new List<(string, IPAddress)>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up)
                continue;
            foreach (var a in nic.GetIPProperties().UnicastAddresses)
                if (a.Address.AddressFamily == AddressFamily.InterNetwork)
                    result.Add((nic.Name, a.Address));
        }
        return result;
    }
}
