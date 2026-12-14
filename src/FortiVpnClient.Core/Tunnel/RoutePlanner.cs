using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Core.Tunnel;

public sealed record RoutePlan(IReadOnlyList<Ipv4Subnet> Routes, string Source, IReadOnlyList<string> Warnings,
    IReadOnlyList<string> VpnConflicts);   // réseaux laissés à une autre connexion active

// Choisit les routes à poser après la connexion, dans cet ordre :
//  1. les réseaux ACCORDÉS par le FortiGate (TSr de sa réponse), s'ils sont précis ;
//  2. sinon (TSr = tout, cas d'un FortiGate qui ne réduit pas), sa liste split tunnel envoyée en
//     Config Mode (INTERNAL_IP4_SUBNET) ;
//  3. sinon refus : on ne fait jamais passer tout le trafic par le site.
// Garde-fous : jamais plus que ce qui a été demandé dans le profil, jamais les plages spéciales,
// jamais l'IP du FortiGate, espace total plafonné. Chevauchement avec un réseau local : avertissement.
public static class RoutePlanner
{
    // En dessous de /8, on considère que c'est (presque) tout Internet
    public const int MinPrefixLength = 8;
    // Plafond de l'espace routé : l'équivalent d'un /8 (16,7 millions d'adresses)
    public const ulong MaxTotalAddresses = 1UL << 24;
    // Plafond du nombre de routes posées
    public const int MaxRoutes = 256;

    // Plages qui ne doivent jamais passer dans le tunnel
    private static readonly Ipv4Subnet[] Reserved =
    {
        new(0x00000000, 8),    // 0.0.0.0/8 « ce réseau »
        new(0x7F000000, 8),    // 127.0.0.0/8 boucle locale
        new(0xA9FE0000, 16),   // 169.254.0.0/16 lien local
        new(0xE0000000, 4),    // 224.0.0.0/4 multicast
        new(0xF0000000, 4),    // 240.0.0.0/4 réservé + diffusion
    };

    public static RoutePlan? Plan(
        IReadOnlyList<Ipv4Subnet>? acceptedTs, IReadOnlyList<Ipv4Subnet>? splitSubnets,
        IPAddress server, out string? error,
        IReadOnlyList<Ipv4Subnet>? requested = null,
        IReadOnlyList<Ipv4Subnet>? localNetworks = null,
        IReadOnlyList<TunnelClaim>? otherTunnels = null)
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
        else
        {
            error = Loc.T("le FortiGate accorde tout le trafic (0.0.0.0/0) sans liste split tunnel : non géré, tout ton trafic passerait par le site",
                    "the FortiGate grants all traffic (0.0.0.0/0) without a split-tunnel list: not supported, all your traffic would go through the site");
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
                error = Loc.T($"l'adresse de ce FortiGate fait partie des réseaux de la connexion « {through.Name} » : déconnecte-la d'abord",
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

        return new RoutePlan(routes, source, warnings, vpnConflicts);
    }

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
    public static string? CheckAssignedIp(
        IPAddress? ip, IPAddress server,
        IReadOnlyList<(string Interface, IPAddress Address)>? activeAddresses = null,
        IReadOnlyList<TunnelClaim>? otherTunnels = null)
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
        return null;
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
