using FortiVpnClient.Core.Localization;
using System;
using System.Collections.Generic;
using System.Linq;

namespace FortiVpnClient.Core.Profiles;

public enum VpnTransport { Udp = 0, Tcp = 1, Auto = 2 }

// Profil de connexion. Ne contient AUCUN secret : la PSK et le mot de passe sont dans des entrées
// séparées du coffre Windows. Le profil lui-même (serveur compris) est aussi stocké dans le coffre.
public sealed class VpnProfile
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string Server { get; set; } = "";       // IP ou nom DNS du FortiGate
    public string Identity { get; set; } = "";     // identifiant IKE et EAP
    public List<string> Subnets { get; set; } = new();   // réseaux distants, notation CIDR. Vide = automatique

    // Encapsulation : UDP 500/4500 (classique), TCP (« IPsec over TCP » du FortiGate), ou Auto (UDP puis TCP)
    public VpnTransport Transport { get; set; } = VpnTransport.Udp;
    public int TcpPort { get; set; } = DefaultTcpPort;   // doit correspondre à « ike-tcp-port » du FortiGate
    public const int DefaultTcpPort = 443;

    // Méthode (et non propriété) : ne doit pas être sérialisée dans le coffre
    public IReadOnlyList<Ipv4Subnet> GetSubnets() => Subnets.Select(Ipv4Subnet.Parse).ToList();

    public override string ToString() => Name;

    // Vérifie le profil avant enregistrement. Renvoie la liste des problèmes (vide si tout va bien).
    // requireIdentity = false : import d'une connexion à compléter (identifiant saisi plus tard).
    public List<string> Validate(bool requireIdentity = true)
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(Name)) errors.Add(Loc.T("Le nom est obligatoire.", "The name is required."));
        else if (Name.Length > 64) errors.Add(Loc.T("Le nom ne doit pas dépasser 64 caractères.", "The name must not exceed 64 characters."));

        if (string.IsNullOrWhiteSpace(Server)) errors.Add(Loc.T("Le serveur est obligatoire.", "The server is required."));
        else if (Uri.CheckHostName(Server.Trim()) is not (UriHostNameType.IPv4 or UriHostNameType.Dns))
            errors.Add(Loc.T("Serveur invalide : IP v4 ou nom DNS attendu.", "Invalid server: IPv4 address or DNS name expected."));

        if (string.IsNullOrWhiteSpace(Identity))
        {
            if (requireIdentity) errors.Add(Loc.T("L'identifiant est obligatoire.", "The username is required."));
        }
        else if (Identity.Any(c => c > 127 || char.IsControl(c)))
            errors.Add(Loc.T("L'identifiant ne doit contenir que des caractères ASCII simples.", "The username must only contain plain ASCII characters."));

        if (!Enum.IsDefined(Transport))
            errors.Add(Loc.T("Encapsulation inconnue.", "Unknown encapsulation."));
        if (Transport != VpnTransport.Udp && TcpPort is < 1 or > 65535)
            errors.Add(Loc.T("Port TCP invalide (1 à 65535).", "Invalid TCP port (1 to 65535)."));

        // Aucun sous-réseau = automatique (réseaux fournis par le FortiGate)
        var parsed = new List<Ipv4Subnet>();
        foreach (var s in Subnets)
        {
            if (Ipv4Subnet.TryParse(s, out var subnet, out var error)) parsed.Add(subnet);
            else errors.Add(Loc.T($"Sous-réseau invalide : {error}.", $"Invalid network: {error}."));
        }
        for (int i = 0; i < parsed.Count; i++)
            for (int j = i + 1; j < parsed.Count; j++)
                if (parsed[i].Overlaps(parsed[j]))
                    errors.Add(Loc.T($"Les sous-réseaux {parsed[i]} et {parsed[j]} se chevauchent.", $"Networks {parsed[i]} and {parsed[j]} overlap."));

        return errors;
    }
}
