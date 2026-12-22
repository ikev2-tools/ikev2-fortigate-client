using FortiVpnClient.Core.Localization;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;
using FortiVpnClient.Core.Ike;

namespace FortiVpnClient.Core.Profiles;

public enum VpnTransport { Udp = 0, Tcp = 1, Auto = 2 }

// Profil de connexion. Ne contient AUCUN secret : la PSK et le mot de passe sont dans des entrées
// séparées du coffre Windows. Le profil lui-même (serveur compris) est aussi stocké dans le coffre.
public sealed class VpnProfile : IJsonOnDeserializing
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

    // Algorithmes (doivent correspondre à la Phase 1 / Phase 2 du FortiGate). Par défaut : AES-256-CBC /
    // SHA-256, tunnel AES-256-CBC / SHA-256, et DH 21 pour une nouvelle connexion (voir DefaultDhGroup).
    public EncryptionAlgorithm IkeEncryption { get; set; } = IkeSuite.Default.Encryption;
    public IntegrityAlgorithm IkeHash { get; set; } = IkeSuite.Default.Hash;
    public DhGroup DhGroup { get; set; } = DefaultDhGroup;

    // Nouvelles connexions : DH 21 (ECP-521). Un profil enregistré avant le choix des algorithmes (champ
    // DhGroup absent du JSON : coffre, export .fvpn, ancienne application) garde DH 20, le seul groupe utilisé
    // jusque-là : sa connexion continue de marcher sans rien changer au FortiGate.
    public const DhGroup DefaultDhGroup = DhGroup.Ecp521;
    void IJsonOnDeserializing.OnDeserializing() => DhGroup = IkeSuite.Default.Group;

    public EncryptionAlgorithm EspEncryption { get; set; } = EspSuite.Default.Encryption;
    public IntegrityAlgorithm EspIntegrity { get; set; } = EspSuite.Default.Integrity;

    public IkeSuite GetIkeSuite() => new(IkeEncryption, IkeHash, DhGroup);
    public EspSuite GetEspSuite() => new(EspEncryption, EspIntegrity);

    // Linux (coffre du service) : compte propriétaire, fixé par le service à la création ou à l'import
    // (« uid:1000 »). null = connexion partagée (créée avant cette règle, ou en root par la commande fortivpn) :
    // tout membre du groupe peut s'y connecter, seul root peut la modifier, l'exporter ou la supprimer.
    // Jamais pris dans un message de l'application ni dans un fichier importé. Absent du JSON si null
    // (anciens profils inchangés).
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Owner { get; set; }

    // Méthode (et non propriété) : ne doit pas être sérialisée dans le coffre
    public IReadOnlyList<Ipv4Subnet> GetSubnets() => Subnets.Select(Ipv4Subnet.Parse).ToList();

    public override string ToString() => Name;

    // Copie (export .fvpn : sans propriétaire, propre à cet ordinateur)
    public VpnProfile CopyWithoutOwner() => new()
    {
        Id = Id, Name = Name, Server = Server, Identity = Identity, Subnets = Subnets.ToList(),
        Transport = Transport, TcpPort = TcpPort, Owner = null,
        IkeEncryption = IkeEncryption, IkeHash = IkeHash, DhGroup = DhGroup,
        EspEncryption = EspEncryption, EspIntegrity = EspIntegrity
    };

    // Serveur ou identifiant différents : la PSK et le mot de passe enregistrés ne doivent pas suivre
    // (ils partiraient vers un autre serveur, ou serviraient à un autre compte)
    public static bool SecretsTargetChanged(VpnProfile before, VpnProfile after) =>
        !string.Equals(before.Server.Trim(), after.Server.Trim(), StringComparison.OrdinalIgnoreCase)
        || !string.Equals(before.Identity.Trim(), after.Identity.Trim(), StringComparison.OrdinalIgnoreCase);

    public const int MaxNameLength = 64;
    public const int MaxIdentityLength = 128;   // même limite que l'identifiant saisi pour une seule connexion (VpnHost)
    public const int MaxServerLength = 253;     // nom DNS complet
    public const int MaxSubnets = 128;

    // Caractère de contrôle (C0, DEL, C1 : ESC des séquences ANSI, retours à la ligne...) ou de mise en forme
    // bidirectionnelle (U+200E/F, U+202A–U+202E, U+2066–U+2069)
    public static bool IsUnsafeNameChar(char c) =>
        char.IsControl(c) || c is '\u200E' or '\u200F' or (>= '\u202A' and <= '\u202E') or (>= '\u2066' and <= '\u2069');

    // Vérifie le profil avant enregistrement. Renvoie la liste des problèmes (vide si tout va bien).
    // requireIdentity = false : import d'une connexion à compléter (identifiant saisi plus tard).
    public List<string> Validate(bool requireIdentity = true)
    {
        var errors = new List<string>();
        // Nom : affiché dans le journal, le terminal (fortivpn list) et les fenêtres. Pas de caractère de contrôle
        // (séquences d'échappement ANSI, retours à la ligne qui imitent une autre ligne de journal) ni d'inversion
        // du sens d'écriture (nom affiché différent du nom réel).
        if (string.IsNullOrWhiteSpace(Name)) errors.Add(Loc.T("Le nom est obligatoire.", "The name is required."));
        else if (Name.Length > MaxNameLength) errors.Add(Loc.T($"Le nom ne doit pas dépasser {MaxNameLength} caractères.", $"The name must not exceed {MaxNameLength} characters."));
        else if (Name.Any(IsUnsafeNameChar))
            errors.Add(Loc.T("Le nom contient un caractère invisible ou de contrôle.", "The name contains an invisible or control character."));

        if (string.IsNullOrWhiteSpace(Server)) errors.Add(Loc.T("Le serveur est obligatoire.", "The server is required."));
        else if (Server.Trim().Length > MaxServerLength || Uri.CheckHostName(Server.Trim()) is not (UriHostNameType.IPv4 or UriHostNameType.Dns))
            errors.Add(Loc.T("Serveur invalide : IP v4 ou nom DNS attendu.", "Invalid server: IPv4 address or DNS name expected."));

        if (string.IsNullOrWhiteSpace(Identity))
        {
            if (requireIdentity) errors.Add(Loc.T("L'identifiant est obligatoire.", "The username is required."));
        }
        else if (Identity.Any(c => c > 127 || char.IsControl(c)))
            errors.Add(Loc.T("L'identifiant ne doit contenir que des caractères ASCII simples.", "The username must only contain plain ASCII characters."));
        else if (Identity.Trim().Length > MaxIdentityLength)
            errors.Add(Loc.T($"L'identifiant ne doit pas dépasser {MaxIdentityLength} caractères.", $"The username must not exceed {MaxIdentityLength} characters."));

        if (Subnets.Count > MaxSubnets)
            errors.Add(Loc.T($"{MaxSubnets} sous-réseaux au plus.", $"At most {MaxSubnets} networks."));

        if (!Enum.IsDefined(Transport))
            errors.Add(Loc.T("Encapsulation inconnue.", "Unknown encapsulation."));
        if (Transport != VpnTransport.Udp && TcpPort is < 1 or > 65535)
            errors.Add(Loc.T("Port TCP invalide (1 à 65535).", "Invalid TCP port (1 to 65535)."));

        if (!Enum.IsDefined(IkeEncryption) || !Enum.IsDefined(IkeHash) || !Enum.IsDefined(DhGroup)
            || !Enum.IsDefined(EspEncryption) || !Enum.IsDefined(EspIntegrity))
            errors.Add(Loc.T("Algorithme de chiffrement inconnu.", "Unknown encryption algorithm."));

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
