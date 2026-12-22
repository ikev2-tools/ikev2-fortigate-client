using System.Runtime.InteropServices;
using System.Text;
using FortiVpnClient.Core.Diagnostics;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Security;
using FortiVpnClient.Core.Session;
using FortiVpnClient.Core.Updates;

namespace FortiVpnClient.Cli;

// Commande « fortivpn » (Linux). Tout se fait en root : le coffre (/etc/fortivpnclient/vault) est
// réservé à root, et le tunnel (interface TUN, routes) demande les droits d'administration.
public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        Loc.Language = DetectLanguage();
        string command = args.Length > 0 ? args[0].ToLowerInvariant() : "help";
        string? target = args.Length > 1 ? string.Join(' ', args.Skip(1)) : null;

        if (command is "help" or "-h" or "--help" or "aide")
        {
            PrintHelp();
            return 0;
        }
        if (command is "version" or "--version")
            return await PrintVersionAsync();

        if (!OperatingSystem.IsLinux())
        {
            Console.Error.WriteLine(Loc.T("Cette commande est la version Linux. Sous Windows, utilise l'application FortiVpnClient.",
                                          "This command is the Linux version. On Windows, use the FortiVpnClient application."));
            return 1;
        }
        if (!Environment.IsPrivilegedProcess)
        {
            Console.Error.WriteLine(Loc.T("Lance la commande avec sudo : sudo fortivpn " + string.Join(' ', args),
                                          "Run the command with sudo: sudo fortivpn " + string.Join(' ', args)));
            return 1;
        }

        try
        {
            return command switch
            {
                "list" or "ls" => List(),
                "add" => Editor.Add(),
                "edit" => Editor.Edit(Require(target)),
                "remove" or "rm" or "delete" => Remove(Require(target)),
                "connect" or "up" => await Connection.RunAsync(Require(target)),
                "disconnect" or "down" => Connection.Disconnect(Require(target)),
                "export" => Transfer.Export(args),
                "import" => Transfer.Import(args),
                "daemon" => await Daemon.RunAsync(),   // service fortivpnd (systemd), pour l'application graphique
                "trust" => Trust(Require(target)),
                "status" => Connection.PrintStatus(),
                "test-tun" => await TestTunAsync(),
                _ => UnknownCommand(command)
            };
        }
        catch (CliException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }

    // Langue du système (LANG / LC_ALL) : français si elle commence par « fr », sinon anglais
    private static UiLanguage DetectLanguage()
    {
        string? lang = Environment.GetEnvironmentVariable("LC_ALL");
        if (string.IsNullOrEmpty(lang)) lang = Environment.GetEnvironmentVariable("LC_MESSAGES");
        if (string.IsNullOrEmpty(lang)) lang = Environment.GetEnvironmentVariable("LANG");
        return lang is not null && lang.StartsWith("fr", StringComparison.OrdinalIgnoreCase) ? UiLanguage.Fr : UiLanguage.En;
    }

    private static string Require(string? target) =>
        string.IsNullOrWhiteSpace(target)
            ? throw new CliException(Loc.T("Indique le nom de la connexion (voir « fortivpn list »).", "Give the connection name (see \"fortivpn list\")."))
            : target;

    // Recherche par identifiant exact ou par nom (voir ProfileLookup). La connexion d'un utilisateur (créée dans
    // l'application) n'est prise par nom qu'après confirmation au terminal : jamais sans personne pour confirmer
    // (service systemd fortivpn@<nom>, entrée redirigée), où il faut donner son identifiant.
    // confirmOwned = false : action sans risque (déconnexion), pas de confirmation.
    internal static VpnProfile Find(string nameOrId, bool confirmOwned = true)
    {
        var result = ProfileLookup.Find(ProfileStore.LoadAll(), nameOrId);
        switch (result.Outcome)
        {
            case ProfileLookupOutcome.Found:
                return result.Profile!;

            case ProfileLookupOutcome.Ambiguous:
                throw new CliException(Loc.T($"Plusieurs connexions s'appellent « {nameOrId} » : donne son identifiant.",
                                             $"Several connections are named \"{nameOrId}\": give its identifier.")
                    + Environment.NewLine + string.Join(Environment.NewLine, result.Matches.Select(p => $"  {p.Id}  {OwnerLabel(p.Owner)}")));

            case ProfileLookupOutcome.OwnedByUser:
            {
                var p = result.Profile!;
                if (!confirmOwned) return p;
                string question = Loc.T(
                    $"« {p.Name} » est une connexion de l'utilisateur {OwnerLabel(p.Owner)} (son serveur, ses réseaux). L'utiliser quand même ?",
                    $"\"{p.Name}\" is a connection of user {OwnerLabel(p.Owner)} (their server, their networks). Use it anyway?");
                bool interactive = !Console.IsInputRedirected && Environment.GetEnvironmentVariable("INVOCATION_ID") is null;   // INVOCATION_ID : lancé par systemd
                if (interactive && Prompt.Confirm(question))
                    return p;
                throw new CliException(Loc.T(
                    $"« {p.Name} » appartient à l'utilisateur {OwnerLabel(p.Owner)} : pour l'utiliser en root, donne son identifiant ({p.Id}).",
                    $"\"{p.Name}\" belongs to user {OwnerLabel(p.Owner)}: to use it as root, give its identifier ({p.Id})."));
            }

            default:
                throw new CliException(Loc.T($"Connexion « {nameOrId} » introuvable (voir « fortivpn list »).",
                                             $"Connection \"{nameOrId}\" not found (see \"fortivpn list\")."));
        }
    }

    // Propriétaire lisible : « partagée » (root), nom du compte, sinon son uid
    internal static string OwnerLabel(string? owner)
    {
        if (owner is null) return Loc.T("partagée (root)", "shared (root)");
        if (owner.StartsWith("uid:", StringComparison.Ordinal) && uint.TryParse(owner.AsSpan(4), out uint uid))
        {
            try
            {
                IntPtr pw = getpwuid(uid);
                if (pw != IntPtr.Zero && Marshal.PtrToStringUTF8(Marshal.ReadIntPtr(pw)) is { Length: > 0 } name)   // pw_name : premier champ
                    return $"{name} (uid {uid})";
            }
            catch (Exception) { }
            return $"uid {uid}";
        }
        return owner;
    }

    [DllImport("libc", SetLastError = true)]
    private static extern IntPtr getpwuid(uint uid);

    private static int List()
    {
        var all = ProfileStore.LoadAll();
        if (all.Count == 0)
        {
            Console.WriteLine(Loc.T("Aucune connexion. Ajoute-en une avec : sudo fortivpn add", "No connection. Add one with: sudo fortivpn add"));
            return 0;
        }
        foreach (var p in all.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase))
        {
            string transport = p.Transport == VpnTransport.Udp ? "UDP" : $"{p.Transport.ToString().ToUpperInvariant()} {p.TcpPort}";
            string nets = p.Subnets.Count == 0 ? Loc.T("réseaux automatiques", "automatic networks") : string.Join(", ", p.Subnets);
            Console.WriteLine($"  {Printable(p.Name),-24} {Printable(p.Identity)}@{p.Server}  [{transport}]  {nets}");
            Console.WriteLine($"      {p.Id}  {OwnerLabel(p.Owner)}");
        }
        return 0;
    }

    // Anciens noms enregistrés avant le contrôle de VpnProfile.Validate : caractères de contrôle neutralisés au terminal
    private static string Printable(string s) =>
        s.Any(VpnProfile.IsUnsafeNameChar) ? new string(s.Select(c => VpnProfile.IsUnsafeNameChar(c) ? '?' : c).ToArray()) : s;

    private static int Remove(string nameOrId)
    {
        var p = Find(nameOrId);
        if (!Prompt.Confirm(Loc.T($"Supprimer « {p.Name} » et ses secrets ?", $"Delete \"{p.Name}\" and its secrets?")))
            return 1;
        ProfileStore.Delete(p.Id);
        Console.WriteLine(Loc.T("Supprimée.", "Deleted."));
        return 0;
    }

    // « fortivpn trust <nom> » : le FortiGate a légitimement changé (nouvelle adresse, remplacement).
    // L'empreinte enregistrée est oubliée ; la prochaine connexion réussie enregistrera le serveur joint.
    private static int Trust(string nameOrId)
    {
        var p = Find(nameOrId);
        if (ServerPinStore.Machine.Forget(p.Id))
            Console.WriteLine(Loc.T($"Empreinte du FortiGate oubliée pour « {p.Name} » : la prochaine connexion réussie enregistrera le serveur joint.",
                                    $"FortiGate fingerprint forgotten for \"{p.Name}\": the next successful connection will save the server reached."));
        else
            Console.WriteLine(Loc.T($"Aucune empreinte enregistrée pour « {p.Name} ».", $"No fingerprint stored for \"{p.Name}\"."));
        return 0;
    }

    private static async Task<int> TestTunAsync()
    {
        Console.WriteLine(Loc.T($"Test local de l'interface (20 s) : lance « ping {TunTest.PingTarget} » dans un autre terminal.",
                                $"Local interface test (20 s): run \"ping {TunTest.PingTarget}\" in another terminal."));
        await TunTest.RunAsync(Console.WriteLine);
        return 0;
    }

    // « fortivpn version » : version, lien du projet, puis vérification de la dernière publication (lecture HTTPS
    // de l'API GitHub, rien n'est téléchargé ni installé)
    private static async Task<int> PrintVersionAsync()
    {
        Console.WriteLine($"fortivpn {UpdateChecker.CurrentVersion.ToString(3)}");
        Console.WriteLine(UpdateChecker.RepoUrl);

        var info = await UpdateChecker.CheckAsync();
        if (info is null)
            Console.WriteLine(Loc.T("Vérification des mises à jour impossible (pas d'accès à Internet ?).",
                                    "Could not check for updates (no Internet access?)."));
        else if (info.IsNewer)
            Console.WriteLine(Loc.T($"Mise à jour disponible : v{info.Latest.ToString(3)} → {info.Url}",
                                    $"Update available: v{info.Latest.ToString(3)} → {info.Url}"));
        else
            Console.WriteLine(Loc.T("À jour.", "Up to date."));
        return 0;
    }

    private static int UnknownCommand(string command)
    {
        Console.Error.WriteLine(Loc.T($"Commande inconnue : {command}", $"Unknown command: {command}"));
        PrintHelp();
        return 1;
    }

    private static void PrintHelp()
    {
        Console.WriteLine(Loc.T(
"""
fortivpn : client VPN IKEv2 pour FortiGate (PSK + identifiant/mot de passe)

  sudo fortivpn add                 ajoute une connexion (questions pas à pas)
  sudo fortivpn list                liste les connexions
  sudo fortivpn edit <nom>          modifie une connexion (Entrée = garder la valeur)
  sudo fortivpn remove <nom>        supprime une connexion et ses secrets
  sudo fortivpn connect <nom>       se connecte ; Ctrl+C pour se déconnecter proprement
                                    (plusieurs connexions possibles : une par terminal ou par service)
  sudo fortivpn disconnect <nom>    déconnecte une connexion (--all : toutes)
  sudo fortivpn export <nom> <f>    exporte une connexion (avec ses secrets) dans un fichier chiffré .fvpn
  sudo fortivpn import <fichier>    importe un fichier .fvpn (demande son mot de passe)
  sudo fortivpn trust <nom>         fait confiance au FortiGate s'il a légitimement changé
  sudo fortivpn status              état des connexions actives
  sudo fortivpn test-tun            test local de l'interface réseau (aucun échange avec le FortiGate)
  fortivpn version                  version installée et recherche d'une mise à jour (sans sudo)

Connexion permanente (démarrage automatique, reconnexion après une coupure) :
  sudo systemctl enable --now fortivpn@<nom>
  sudo systemctl stop fortivpn@<nom>         journalctl -u fortivpn@<nom> -f
""",
"""
fortivpn: IKEv2 VPN client for FortiGate (PSK + username/password)

  sudo fortivpn add                 add a connection (step-by-step questions)
  sudo fortivpn list                list connections
  sudo fortivpn edit <name>         edit a connection (Enter = keep the value)
  sudo fortivpn remove <name>       delete a connection and its secrets
  sudo fortivpn connect <name>      connect; Ctrl+C to disconnect cleanly
                                    (several connections possible: one per terminal or service)
  sudo fortivpn disconnect <name>   disconnect a connection (--all: all of them)
  sudo fortivpn export <name> <f>   export a connection (with its secrets) to an encrypted .fvpn file
  sudo fortivpn import <file>       import a .fvpn file (asks for its password)
  sudo fortivpn trust <name>        trust the FortiGate after a legitimate change
  sudo fortivpn status              state of active connections
  sudo fortivpn test-tun            local network interface test (no FortiGate traffic)
  fortivpn version                  installed version and update check (no sudo needed)

Permanent connection (starts at boot, reconnects after a drop):
  sudo systemctl enable --now fortivpn@<name>
  sudo systemctl stop fortivpn@<name>        journalctl -u fortivpn@<name> -f
"""));
    }
}

public sealed class CliException(string message) : Exception(message);
