using FortiVpnClient.Core.Localization;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

namespace FortiVpnClient.Core.Profiles;

// Sous-réseau IPv4 en notation CIDR (ex. 10.0.0.0/24), toujours normalisé sur l'adresse réseau.
// Le parsing strict garantit qu'aucune saisie libre n'arrive telle quelle dans une commande PowerShell.
public readonly record struct Ipv4Subnet(uint Network, int PrefixLength)
{
    public uint Mask => PrefixLength == 0 ? 0 : uint.MaxValue << (32 - PrefixLength);
    public uint Broadcast => Network | ~Mask;

    public IPAddress Start => ToAddress(Network);
    public IPAddress End => ToAddress(Broadcast);

    public override string ToString() => $"{Start}/{PrefixLength}";

    public static bool TryParse(string? text, out Ipv4Subnet subnet, out string? error)
    {
        subnet = default;
        error = null;
        text = text?.Trim();
        if (string.IsNullOrEmpty(text))
        {
            error = Loc.T("sous-réseau vide", "empty network");
            return false;
        }

        string[] parts = text.Split('/');
        if (parts.Length != 2 || !int.TryParse(parts[1], out int prefix) || prefix < 1 || prefix > 32)
        {
            error = Loc.T($"« {text} » : format attendu a.b.c.d/n (n entre 1 et 32)", $"\"{text}\": expected format a.b.c.d/n (n between 1 and 32)");
            return false;
        }
        if (!IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork
            || parts[0].Split('.').Length != 4)
        {
            error = Loc.T($"« {text} » : adresse IPv4 invalide", $"\"{text}\": invalid IPv4 address");
            return false;
        }

        uint value = BinaryPrimitives.ReadUInt32BigEndian(ip.GetAddressBytes());
        var s = new Ipv4Subnet(0, prefix);
        subnet = s with { Network = value & s.Mask };
        return true;
    }

    public static Ipv4Subnet Parse(string text) =>
        TryParse(text, out var s, out var error) ? s : throw new FormatException(error);

    public bool Overlaps(Ipv4Subnet other) => Network <= other.Broadcast && other.Network <= Broadcast;

    public bool Contains(IPAddress ip) =>
        ip.AddressFamily == AddressFamily.InterNetwork &&
        (BinaryPrimitives.ReadUInt32BigEndian(ip.GetAddressBytes()) & Mask) == Network;

    // Tout le plan IPv4 (0.0.0.0/0) : jamais accepté en saisie, sert à demander « tout » au FortiGate
    public static Ipv4Subnet Everything => new(0, 0);

    // Découpe une plage d'adresses (format des traffic selectors IKE) en blocs CIDR exacts
    public static List<Ipv4Subnet> FromRange(IPAddress start, IPAddress end)
    {
        ulong s = BinaryPrimitives.ReadUInt32BigEndian(start.GetAddressBytes());
        ulong e = BinaryPrimitives.ReadUInt32BigEndian(end.GetAddressBytes());
        var result = new List<Ipv4Subnet>();
        while (s <= e)
        {
            // Plus grand bloc aligné sur s qui ne dépasse pas e
            int size = s == 0 ? 32 : System.Numerics.BitOperations.TrailingZeroCount(s);
            while (size > 0 && s + (1UL << size) - 1 > e)
                size--;
            result.Add(new Ipv4Subnet((uint)s, 32 - size));
            s += 1UL << size;
        }
        return result;
    }

    private static IPAddress ToAddress(uint value)
    {
        var b = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(b, value);
        return new IPAddress(b);
    }
}
