using System.Text;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Cli;

// Ajout et modification d'une connexion, question par question
internal static class Editor
{
    public static int Add()
    {
        Console.WriteLine(Loc.T("Nouvelle connexion (les secrets ne s'affichent pas pendant la saisie).",
                                "New connection (secrets are not shown while typing)."));
        return Fill(new VpnProfile(), existing: false);
    }

    public static int Edit(string nameOrId)
    {
        var p = Program.Find(nameOrId);
        Console.WriteLine(Loc.T($"Modification de « {p.Name} ». Entrée = garder la valeur entre crochets.",
                                $"Editing \"{p.Name}\". Enter = keep the value in brackets."));
        return Fill(p, existing: true);
    }

    private static int Fill(VpnProfile p, bool existing)
    {
        var before = existing ? p.CopyWithoutOwner() : null;
        p.Name = Prompt.Ask(Loc.T("Nom", "Name"), existing ? p.Name : null);
        p.Server = Prompt.Ask(Loc.T("Serveur (IP ou nom du FortiGate)", "Server (FortiGate IP or name)"), existing ? p.Server : null);
        p.Identity = Prompt.Ask(Loc.T("Identifiant", "Username"), existing ? p.Identity : null);
        // Serveur ou identifiant changés : les secrets enregistrés ne suivent pas, ils doivent être ressaisis
        if (before is not null && VpnProfile.SecretsTargetChanged(before, p))
        {
            Console.WriteLine(Loc.T("Serveur ou identifiant modifié : ressaisis la PSK et le mot de passe (sinon ils seront effacés).",
                                    "Server or username changed: enter the PSK and password again (otherwise they will be erased)."));
            existing = false;
        }

        string transport = Prompt.Ask(Loc.T("Encapsulation udp / tcp / auto", "Encapsulation udp / tcp / auto"),
            p.Transport.ToString().ToLowerInvariant());
        p.Transport = transport.ToLowerInvariant() switch
        {
            "udp" => VpnTransport.Udp,
            "tcp" => VpnTransport.Tcp,
            "auto" => VpnTransport.Auto,
            _ => throw new CliException(Loc.T("Encapsulation inconnue : udp, tcp ou auto.", "Unknown encapsulation: udp, tcp or auto."))
        };
        if (p.Transport != VpnTransport.Udp)
        {
            string port = Prompt.Ask(Loc.T("Port TCP du FortiGate", "FortiGate TCP port"), p.TcpPort.ToString());
            p.TcpPort = int.TryParse(port, out int n) ? n : 0;   // 0 : signalé par la validation
        }

        // Algorithmes : doivent correspondre à la Phase 1 et à la Phase 2 du FortiGate
        Console.WriteLine(Loc.T("Chiffrement (doit correspondre au FortiGate ; par défaut AES-256-CBC, SHA-256, DH 20).",
                                "Encryption (must match the FortiGate; default AES-256-CBC, SHA-256, DH 20)."));
        p.IkeEncryption = Prompt.Choose(Loc.T("Phase 1 (IKE) - chiffrement", "Phase 1 (IKE) - encryption"),
            CryptoAlgorithms.Encryptions, CryptoAlgorithms.Name, p.IkeEncryption);
        p.IkeHash = Prompt.Choose(Loc.T("Phase 1 (IKE) - hachage (PRF / intégrité)", "Phase 1 (IKE) - hash (PRF / integrity)"),
            CryptoAlgorithms.Hashes, h => CryptoAlgorithms.Name(h) + Weak(CryptoAlgorithms.IsWeak(h)), p.IkeHash);
        p.DhGroup = Prompt.Choose(Loc.T("Phase 1 (IKE) - groupe DH", "Phase 1 (IKE) - DH group"),
            CryptoAlgorithms.Groups, g => CryptoAlgorithms.Name(g) + Weak(CryptoAlgorithms.IsWeak(g)), p.DhGroup);
        p.EspEncryption = Prompt.Choose(Loc.T("Phase 2 (ESP, tunnel) - chiffrement", "Phase 2 (ESP, tunnel) - encryption"),
            CryptoAlgorithms.Encryptions, CryptoAlgorithms.Name, p.EspEncryption);
        // AES-GCM authentifie lui-même le tunnel : pas d'intégrité à choisir (la valeur actuelle est gardée)
        if (!CryptoAlgorithms.IsAead(p.EspEncryption))
            p.EspIntegrity = Prompt.Choose(Loc.T("Phase 2 (ESP, tunnel) - intégrité", "Phase 2 (ESP, tunnel) - integrity"),
                CryptoAlgorithms.Hashes, h => CryptoAlgorithms.Name(h) + Weak(CryptoAlgorithms.IsWeak(h)), p.EspIntegrity);

        string currentNets = p.Subnets.Count == 0 ? "auto" : string.Join(", ", p.Subnets);
        string nets = Prompt.Ask(Loc.T("Réseaux distants (auto = fournis par le FortiGate, sinon 10.0.0.0/24, ...)",
                                       "Remote networks (auto = provided by the FortiGate, otherwise 10.0.0.0/24, ...)"), currentNets);
        p.Subnets = nets.Equals("auto", StringComparison.OrdinalIgnoreCase)
            ? new List<string>()
            : nets.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

        string keep = existing ? Loc.T(" (Entrée = garder l'actuelle)", " (Enter = keep current)") : "";
        byte[]? psk = Prompt.Secret(Loc.T("PSK", "PSK") + keep, Encoding.UTF8);
        byte[]? password = Prompt.Secret(Loc.T("Mot de passe", "Password") + (existing ? Loc.T(" (Entrée = garder l'actuel)", " (Enter = keep current)") : ""),
                                         Encoding.Unicode);   // UTF-16LE, comme sous Windows (MSCHAPv2)
        try
        {
            if (ProfileStore.Save(p, psk, password))
                Console.WriteLine(Loc.T("Secrets non ressaisis effacés : complète la connexion avec « sudo fortivpn edit » avant de te connecter.",
                                        "Secrets not re-entered were erased: complete the connection with \"sudo fortivpn edit\" before connecting."));
        }
        catch (ProfileValidationException ex)
        {
            Console.Error.WriteLine(Loc.T("Connexion non enregistrée :", "Connection not saved:"));
            foreach (var e in ex.Errors) Console.Error.WriteLine("  - " + e);
            return 1;
        }
        finally
        {
            if (psk is not null) Array.Clear(psk);
            if (password is not null) Array.Clear(password);
        }

        Console.WriteLine(Loc.T($"Enregistrée. Connexion : sudo fortivpn connect \"{p.Name}\"",
                                $"Saved. Connect with: sudo fortivpn connect \"{p.Name}\""));
        return 0;
    }

    // Suffixe des algorithmes faibles (SHA-1, DH 14), gardés pour les vieux FortiGate
    private static string Weak(bool weak) => weak ? Loc.T(" (déconseillé)", " (not recommended)") : "";
}
