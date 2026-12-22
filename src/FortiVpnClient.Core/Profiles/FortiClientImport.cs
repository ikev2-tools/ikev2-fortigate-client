using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Xml.Linq;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Profiles;

// Une connexion lue dans un export FortiClient : le profil prérempli, et ce qu'il faut savoir.
// Les secrets (PSK, mot de passe, identifiant) ne sont PAS repris : FortiClient les chiffre avec une clé
// qu'il garde pour lui, illisible hors de FortiClient et absente sous Linux. L'utilisateur les saisit
// (il les connaît). Tout le reste — serveur, chiffrement, réseaux — est repris automatiquement.
public sealed record ImportedConnection(VpnProfile Profile, IReadOnlyList<string> Warnings, bool HadUsername);

public sealed record ImportResult(IReadOnlyList<ImportedConnection> Connections, IReadOnlyList<string> Skipped);

// Ce qui manque à une connexion pour pouvoir se connecter (après import : souvent les trois)
public sealed record MissingSecrets(bool Identity, bool Psk, bool Password)
{
    public bool Any => Identity || Psk || Password;
}

// Lecture d'un fichier de configuration FortiClient (.conf / XML) : connexions IPsec IKEv2.
public static class FortiClientImport
{
    public static ImportResult Parse(string xml)
    {
        XDocument doc;
        try { doc = XDocument.Parse(xml); }
        catch (Exception ex)
        {
            throw new FormatException(Loc.T($"Fichier illisible (XML invalide) : {ex.Message}", $"Unreadable file (invalid XML): {ex.Message}"));
        }

        var root = doc.Root;
        if (root is null || root.Name.LocalName != "forticlient_configuration")
            throw new FormatException(Loc.T("Ce n'est pas un export de configuration FortiClient.", "This is not a FortiClient configuration export."));

        // Connexions IPsec : <forticlient_configuration><vpn><ipsecvpn><connections><connection>
        var connections = doc.Descendants("ipsecvpn").Descendants("connection").ToList();

        var imported = new List<ImportedConnection>();
        var skipped = new List<string>();

        // Connexions SSL-VPN : non gérées (ce client fait de l'IPsec IKEv2). On les signale sans les importer.
        foreach (var ssl in doc.Descendants("sslvpn").Descendants("connection"))
        {
            string n = Trim((string?)ssl.Element("name") ?? "");
            if (n.Length > 0) skipped.Add($"{n} ({Loc.T("SSL-VPN, non géré", "SSL-VPN, not supported")})");
        }

        if (connections.Count == 0)
            throw new FormatException(skipped.Count > 0
                ? Loc.T($"Ce fichier ne contient que des connexions SSL-VPN ({skipped.Count}), non gérées par ce client (IPsec IKEv2 uniquement).",
                        $"This file only contains SSL-VPN connections ({skipped.Count}), not supported by this client (IPsec IKEv2 only).")
                : Loc.T("Aucune connexion IPsec dans ce fichier.", "No IPsec connection in this file."));

        foreach (var c in connections)
        {
            string name = (string?)c.Element("name") ?? "";
            var ike = c.Element("ike_settings");
            if (ike is null) { skipped.Add($"{Trim(name)} ({Loc.T("sans paramètres IKE", "no IKE settings")})"); continue; }

            // IKEv2 uniquement (notre client ne gère pas IKEv1)
            string version = (string?)ike.Element("version") ?? "";
            if (version.Trim() != "2")
            {
                skipped.Add($"{Trim(name)} (IKEv{(version.Trim() is "" ? "1" : version.Trim())} {Loc.T("non géré", "not supported")})");
                continue;
            }

            string server = ((string?)ike.Element("server") ?? "").Trim();
            string authMethod = ((string?)ike.Element("authentication_method") ?? "").Trim();

            var warnings = new List<string>();
            var profile = new VpnProfile
            {
                Name = Trim(name),
                Server = server,
                Identity = "",   // chiffré dans le fichier : à saisir
                Subnets = ReadRemoteNetworks(c, warnings)
            };

            // Authentification : notre client fait PSK + identifiant/mot de passe (EAP)
            if (!authMethod.Equals("Preshared Key", StringComparison.OrdinalIgnoreCase) && authMethod.Length > 0)
                warnings.Add(Loc.T($"méthode d'authentification « {authMethod} » : ce client utilise une clé pré-partagée (PSK) + identifiant/mot de passe",
                                   $"authentication method \"{authMethod}\": this client uses a pre-shared key (PSK) + username/password"));

            // Chiffrement : repris du fichier quand ce client sait le faire (sinon valeurs par défaut)
            ApplyProposals(profile, ike, c, warnings);
            ApplyDhGroup(profile, ike, warnings);

            if (((string?)ike.Element("mode_config") ?? "").Trim() == "0")
                warnings.Add(Loc.T("le « Config Mode » n'était pas activé : ce client en a besoin (adresse IP fournie par le FortiGate)",
                                   "\"Config Mode\" was not enabled: this client needs it (IP address provided by the FortiGate)"));

            // Encapsulation : ce fichier n'indique pas de TCP ; UDP par défaut. Si la connexion ne passe pas,
            // l'utilisateur peut basculer en TCP dans la fiche.
            profile.Transport = VpnTransport.Udp;

            bool hadUsername = ike.Element("xauth")?.Element("username")?.Value.StartsWith("EncX", StringComparison.OrdinalIgnoreCase) == true;

            var problems = profile.Validate();
            if (problems.Any(p => p.Contains("serveur", StringComparison.OrdinalIgnoreCase) || p.Contains("server", StringComparison.OrdinalIgnoreCase)))
            {
                skipped.Add($"{Trim(name)} ({Loc.T("serveur absent ou invalide", "server missing or invalid")})");
                continue;
            }
            imported.Add(new ImportedConnection(profile, warnings, hadUsername));
        }

        return new ImportResult(imported, skipped);
    }

    // <ipsec_settings><remote_networks><network><addr>/<mask>. 0.0.0.0/0 = tout → automatique (liste vide).
    // IPv6 ignoré. Les réseaux précis deviennent des routes (notation CIDR).
    private static List<string> ReadRemoteNetworks(XElement connection, List<string> warnings)
    {
        var subnets = new List<string>();
        foreach (var net in connection.Element("ipsec_settings")?.Element("remote_networks")?.Elements("network") ?? Enumerable.Empty<XElement>())
        {
            string addr = ((string?)net.Element("addr") ?? "").Trim();
            string mask = ((string?)net.Element("mask") ?? "").Trim();
            if (addr.Contains(':') || mask.Contains(':')) continue;   // IPv6 : non transporté
            if (!IPAddress.TryParse(addr, out var a) || a.AddressFamily != AddressFamily.InterNetwork) continue;
            if (!TryMaskToPrefix(mask, out int prefix)) { warnings.Add(Loc.T($"réseau {addr}/{mask} ignoré (masque non géré)", $"network {addr}/{mask} ignored (unsupported mask)")); continue; }
            if (addr == "0.0.0.0" && prefix == 0) continue;   // tout le trafic → automatique
            if (Ipv4Subnet.TryParse($"{addr}/{prefix}", out var s, out _)) subnets.Add(s.ToString());
        }
        return subnets;
    }

    private static bool TryMaskToPrefix(string mask, out int prefix)
    {
        prefix = 0;
        if (!IPAddress.TryParse(mask, out var m) || m.AddressFamily != AddressFamily.InterNetwork) return false;
        uint bits = BitConverter.ToUInt32(m.GetAddressBytes().Reverse().ToArray());
        // Masque contigu uniquement (255.255.255.0...)
        uint z = ~bits;
        if ((z & (z + 1)) != 0) return false;
        prefix = System.Numerics.BitOperations.PopCount(bits);
        return true;
    }

    // Propositions FortiClient « AES256|SHA256 », « AES128GCM|PRFSHA384 »... (ordre = préférence).
    // Phase 1 (<ike>) et Phase 2 (<ipsec_settings>) : la première proposition que ce client sait faire
    // est reprise dans le profil. Avertit si aucune ne convient (valeurs par défaut gardées).
    private static void ApplyProposals(VpnProfile profile, XElement ike, XElement connection, List<string> warnings)
    {
        static List<string> Read(XElement? parent) =>
            parent?.Element("proposals")?.Elements("proposal").Select(p => p.Value.Trim()).Where(p => p.Length > 0).ToList()
            ?? new List<string>();

        var phase1 = Read(ike);
        if (phase1.Count > 0)
        {
            var match = phase1.Select(ParseProposal).FirstOrDefault(p => p is not null);
            if (match is { } m) { profile.IkeEncryption = m.Enc; profile.IkeHash = m.Hash; }
            else warnings.Add(Loc.T($"chiffrement Phase 1 du FortiGate ({string.Join(", ", phase1)}) non géré : AES-256 / SHA-256 gardés",
                                    $"FortiGate Phase 1 encryption ({string.Join(", ", phase1)}) not supported: AES-256 / SHA-256 kept"));
        }

        var phase2 = Read(connection.Element("ipsec_settings"));
        if (phase2.Count > 0)
        {
            var match = phase2.Select(ParseProposal).FirstOrDefault(p => p is not null);
            if (match is { } m) { profile.EspEncryption = m.Enc; profile.EspIntegrity = m.Hash; }
            else warnings.Add(Loc.T($"chiffrement Phase 2 du FortiGate ({string.Join(", ", phase2)}) non géré : AES-256 / SHA-256 gardés",
                                    $"FortiGate Phase 2 encryption ({string.Join(", ", phase2)}) not supported: AES-256 / SHA-256 kept"));
        }
    }

    internal static (EncryptionAlgorithm Enc, IntegrityAlgorithm Hash)? ParseProposal(string proposal)
    {
        var parts = proposal.ToUpperInvariant().Replace("-", "").Split('|', StringSplitOptions.TrimEntries);
        if (parts.Length < 1) return null;
        EncryptionAlgorithm? enc = parts[0] switch
        {
            "AES128" => EncryptionAlgorithm.Aes128Cbc,
            "AES192" => EncryptionAlgorithm.Aes192Cbc,
            "AES256" => EncryptionAlgorithm.Aes256Cbc,
            "AES128GCM" => EncryptionAlgorithm.Aes128Gcm,
            "AES256GCM" => EncryptionAlgorithm.Aes256Gcm,
            _ => null,
        };
        if (enc is null) return null;
        string h = parts.Length > 1 ? parts[1] : "";
        if (h.StartsWith("PRF")) h = h[3..];
        IntegrityAlgorithm? hash = h switch
        {
            "SHA1" => IntegrityAlgorithm.Sha1,
            "SHA256" => IntegrityAlgorithm.Sha256,
            "SHA384" => IntegrityAlgorithm.Sha384,
            "SHA512" => IntegrityAlgorithm.Sha512,
            "" when CryptoAlgorithms.IsAead(enc.Value) => IntegrityAlgorithm.Sha256,
            _ => null,
        };
        return hash is null ? null : (enc.Value, hash.Value);
    }

    // DH group FortiClient « 20;21; » ou « 20 » : 21 s'il y est, sinon 20, sinon le premier groupe géré
    private static void ApplyDhGroup(VpnProfile profile, XElement ike, List<string> warnings)
    {
        var groups = (((string?)ike.Element("dhgroup")) ?? "")
            .Split(new[] { ';', ',', ' ' }, StringSplitOptions.RemoveEmptyEntries).ToList();
        if (groups.Count == 0) return;
        var supported = groups
            .Select(g => int.TryParse(g, NumberStyles.None, CultureInfo.InvariantCulture, out int n) ? n : -1)
            .Where(n => Enum.IsDefined(typeof(DhGroup), n)).Select(n => (DhGroup)n).ToList();
        if (supported.Count == 0)
            warnings.Add(Loc.T($"groupe DH du FortiGate ({string.Join(", ", groups)}) non géré : groupe 21 gardé",
                               $"FortiGate DH group ({string.Join(", ", groups)}) not supported: group 21 kept"));
        else
            profile.DhGroup = supported.Contains(DhGroup.Ecp521) ? DhGroup.Ecp521
                : supported.Contains(DhGroup.Ecp384) ? DhGroup.Ecp384 : supported[0];
    }

    // Nom repris du fichier : caractères de contrôle ou d'inversion d'écriture retirés (refusés par VpnProfile.Validate)
    private static string Trim(string name)
    {
        name = new string(name.Where(c => !VpnProfile.IsUnsafeNameChar(c)).ToArray()).Trim();
        return name.Length > VpnProfile.MaxNameLength ? name[..VpnProfile.MaxNameLength] : name;
    }
}
