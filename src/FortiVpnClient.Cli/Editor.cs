using System.Text;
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
}
