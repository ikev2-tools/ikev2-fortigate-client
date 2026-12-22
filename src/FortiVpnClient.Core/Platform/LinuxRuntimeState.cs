using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.Versioning;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Security;
using FortiVpnClient.Core.Session;
using FortiVpnClient.Core.Tunnel;

namespace FortiVpnClient.Core.Platform;

// État partagé des connexions Linux, dans /run/fortivpnclient (root uniquement, effacé au redémarrage) :
//  - <id>.lock : une connexion ne peut être lancée qu'une fois (commande fortivpn ou service fortivpnd) ;
//  - <id>.status : état, interface, FortiGate et réseaux de chaque connexion active, lus par
//    « fortivpn status » et par les autres processus (deux VPN ne prennent jamais le même réseau).
[SupportedOSPlatform("linux")]
public static class LinuxRuntimeState
{
    public const string RunDir = "/run/fortivpnclient";

    public sealed record Entry(Guid Id, int Pid, IReadOnlyDictionary<string, string> Values)
    {
        public string Name => Values.GetValueOrDefault("name", Id.ToString());
    }

    private static string LockPath(Guid id) => Path.Combine(RunDir, $"{id}.lock");
    private static string StatusPath(Guid id) => Path.Combine(RunDir, $"{id}.status");

    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode GroupOrOthers = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                                             | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    // Dossier réservé à root (700). Personne d'autre ne le lit : « fortivpn status » se lance avec sudo, et
    // l'application graphique passe par le service. Le service fortivpnd le crée en 711 (RuntimeDirectoryMode,
    // commun avec /run/fortivpnd qui doit rester traversable pour le socket) : les droits sont resserrés ici.
    private static void EnsureDir()
    {
        Directory.CreateDirectory(RunDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        if (Environment.IsPrivilegedProcess && ServerPinStore.UnixOwner(RunDir) is null or 0
            && (File.GetUnixFileMode(RunDir) & GroupOrOthers) != 0)
            File.SetUnixFileMode(RunDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    // Verrou de la connexion (null : déjà lancée ailleurs). Relâché automatiquement si le processus meurt.
    // Fichier 600 appartenant à root : un utilisateur qui connaît l'identifiant d'une connexion ne peut ni l'ouvrir
    // ni le verrouiller pour bloquer cette connexion. Un fichier déjà présent mais douteux (lien, autre propriétaire,
    // lisible par d'autres : ancienne version) est remplacé par un fichier neuf (un verrou pris dessus ne compte plus).
    public static FileStream? TryLock(Guid id)
    {
        EnsureDir();
        string path = LockPath(id);
        try
        {
            var info = new FileInfo(path);
            if (info.LinkTarget is not null || (info.Exists && !IsTrustedLockFile(path)))
                File.Delete(path);   // supprime l'entrée (jamais la cible d'un lien)
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }

        var options = new FileStreamOptions
        {
            Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None,
            UnixCreateMode = OwnerOnly   // 600 dès la création
        };
        try { return new FileStream(path, options); }
        catch (IOException) { return null; }
    }

    private static bool IsTrustedLockFile(string path) =>
        ServerPinStore.UnixOwner(path) is null or 0 && (File.GetUnixFileMode(path) & GroupOrOthers) == 0;

    public static void Write(Guid id, string name, VpnSession s)
    {
        try
        {
            EnsureDir();
            string content =
                $"pid={Environment.ProcessId}\n" +
                $"name={OneLine(name)}\n" +
                $"state={s.State}\n" +
                $"describe={OneLine(s.Describe())}\n" +
                $"server={s.Server}\n" +
                $"routes={string.Join(',', s.Routes)}\n" +
                $"fulltunnel={(s.FullTunnel ? "1" : "0")}\n" +
                $"device={s.DeviceName}\n" +
                $"sent={s.BytesSent / 1024}\n" +
                $"received={s.BytesReceived / 1024}\n" +
                $"problem={OneLine(s.LastProblem?.ToString() ?? "")}\n";
            string path = StatusPath(id);
            string temp = path + ".tmp";
            var options = new FileStreamOptions
            {
                Mode = FileMode.Create, Access = FileAccess.Write,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
            };
            using (var fs = new FileStream(temp, options))
            using (var w = new StreamWriter(fs))
                w.Write(content);
            File.Move(temp, path, overwrite: true);
        }
        catch (Exception) { /* état non publié : sans gravité */ }
    }

    public static void Delete(Guid id)
    {
        try { File.Delete(StatusPath(id)); } catch (Exception) { }
    }

    // Connexions vivantes (processus encore présent)
    public static List<Entry> ReadAll()
    {
        var result = new List<Entry>();
        if (!Directory.Exists(RunDir)) return result;
        foreach (var path in Directory.EnumerateFiles(RunDir, "*.status"))
        {
            if (!Guid.TryParse(Path.GetFileNameWithoutExtension(path), out var id)) continue;
            Dictionary<string, string> values;
            try
            {
                values = File.ReadAllLines(path).Select(l => l.Split('=', 2)).Where(kv => kv.Length == 2)
                    .GroupBy(kv => kv[0]).ToDictionary(g => g.Key, g => g.First()[1]);
            }
            catch (IOException) { continue; }
            if (values.TryGetValue("pid", out var p) && int.TryParse(p, out int pid) && Directory.Exists($"/proc/{pid}"))
                result.Add(new Entry(id, pid, values));
        }
        return result;
    }

    // Réseaux pris par les connexions des AUTRES processus (celles de ce processus sont dans TunnelRegistry)
    public static IEnumerable<TunnelClaim> OtherProcessClaims()
    {
        foreach (var s in ReadAll().Where(e => e.Pid != Environment.ProcessId))
        {
            if (!s.Values.TryGetValue("server", out var server) || !IPAddress.TryParse(server, out var ip)) continue;
            var routes = s.Values.GetValueOrDefault("routes", "")
                .Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Select(r => Ipv4Subnet.TryParse(r, out var net, out _) ? net : (Ipv4Subnet?)null)
                .Where(n => n is not null).Select(n => n!.Value).ToList();
            yield return new TunnelClaim(s.Id, s.Name, ip, routes);
        }
    }

    private static string OneLine(string s) => s.Replace('\n', ' ').Replace('\r', ' ');
}
