using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Core.Tunnel;

// Filtre des paquets déchiffrés avant leur injection dans l'interface du tunnel (RFC 4301 §5.2) : le FortiGate
// (ou quiconque connaît les clés ESP) ne peut pas injecter n'importe quelle source dans la pile du PC.
// Utilisé par la vraie connexion (VpnSession) ET par le test du tunnel (IkeTunnelTest) : une seule règle.
// Paquet accepté seulement s'il est :
//  - IPv4, d'en-tête plausible, destiné à notre IP interne ;
//  - d'une source hors des plages spéciales (0/8, 127/8, 169.254/16, 224/4, 240/4), toujours ;
//  - d'une source comprise dans les réseaux routés dans le tunnel ;
//  - en tunnel complet (0/1 + 128/1, qui couvrent « tout ») : d'une source hors des réseaux locaux du PC
//    (relevés à la connexion). Ces réseaux sont joints par la carte physique : un paquet du tunnel qui
//    prétend en venir (box, imprimante, NAS) est forcément usurpé.
public sealed class InboundFilter
{
    private readonly uint _assignedIp;
    private readonly Ipv4Subnet[] _routes;
    private readonly Ipv4Subnet[] _localNetworks;   // vide hors tunnel complet

    public bool FullTunnel { get; }

    public InboundFilter(IPAddress assignedIp, IReadOnlyList<Ipv4Subnet> routes, IReadOnlyList<Ipv4Subnet>? localNetworks = null)
    {
        if (assignedIp.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("IPv4 expected", nameof(assignedIp));
        _assignedIp = BinaryPrimitives.ReadUInt32BigEndian(assignedIp.GetAddressBytes());
        _routes = [.. routes];
        FullTunnel = RoutePlanner.IsFullTunnel(routes);
        // Hors tunnel complet, un réseau du site peut chevaucher un réseau local (avertissement à la connexion) :
        // ses sources restent alors légitimes dans le tunnel
        _localNetworks = FullTunnel && localNetworks is not null ? [.. localNetworks] : [];
    }

    public bool Allows(ReadOnlySpan<byte> ip) => IsAllowed(ip, _assignedIp, _routes, _localNetworks);

    // Règle commune. localNetworks : seulement en tunnel complet (sinon liste vide)
    public static bool IsAllowed(ReadOnlySpan<byte> ip, uint assignedIp, ReadOnlySpan<Ipv4Subnet> routes, ReadOnlySpan<Ipv4Subnet> localNetworks)
    {
        if (ip.Length < 20 || (ip[0] >> 4) != 4)
            return false;
        uint src = BinaryPrimitives.ReadUInt32BigEndian(ip.Slice(12));
        uint dst = BinaryPrimitives.ReadUInt32BigEndian(ip.Slice(16));
        if (dst != assignedIp)
            return false;
        if (RoutePlanner.IsReserved(src))
            return false;
        foreach (var l in localNetworks)
            if ((src & l.Mask) == l.Network)
                return false;
        foreach (var r in routes)
            if ((src & r.Mask) == r.Network)
                return true;
        return false;
    }
}
