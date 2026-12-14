using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace FortiVpnClient.Core.Security;

// Empreinte d'un FortiGate : l'adresse réellement jointe et l'identité (IDr) qu'il annonce, signée avec la PSK.
// Server : la valeur saisie dans le profil (nom ou IP). Si on la modifie, l'ancienne empreinte ne compte plus.
public sealed record ServerPin(string Server, string Address, string Identity, DateTime FirstSeenUtc);

public enum PinCheck
{
    NoPin,      // première connexion (ou serveur modifié dans le profil) : rien à comparer
    Match,      // même FortiGate que d'habitude
    Changed     // adresse ou identité différente : possible faux FortiGate
}

// Empreintes connues, une par connexion (« trust on first use »).
// La PSK est partagée par tous les utilisateurs du VPN : quelqu'un qui la connaît peut monter un faux FortiGate
// (faux Wi-Fi, DNS piégé) pour récolter identifiant et mot de passe. L'empreinte est vérifiée après la preuve PSK
// et AVANT l'échange MSCHAPv2. Elle n'est enregistrée qu'après une connexion complète : le serveur a alors aussi
// prouvé qu'il connaît le mot de passe (MSCHAPv2 S= et AUTH final), ce qu'un faux FortiGate ne peut pas faire.
//
// Stockage côté moteur (droits administrateur / root), jamais côté interface :
//   Windows : %ProgramData%\FortiVpnClient\server-pins.json (dossier réservé à SYSTEM et aux administrateurs)
//   Linux   : /etc/fortivpnclient/server-pins.json (0600, root)
public sealed class ServerPinStore
{
    private static readonly Lazy<ServerPinStore> _machine = new(() => new ServerPinStore(DefaultPath, secure: true));
    public static ServerPinStore Machine => _machine.Value;

    public static string DefaultPath => OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FortiVpnClient", "server-pins.json")
        : "/etc/fortivpnclient/server-pins.json";

    private readonly string _path;
    private readonly bool _secure;
    private readonly object _lock = new();

    public ServerPinStore(string path, bool secure = false)
    {
        _path = path;
        _secure = secure;
    }

    public (PinCheck Result, ServerPin? Known) Check(Guid profileId, ServerPin observed)
    {
        lock (_lock)
        {
            if (!Load().TryGetValue(profileId, out var known)
                || !string.Equals(known.Server, observed.Server, StringComparison.OrdinalIgnoreCase))
                return (PinCheck.NoPin, null);
            bool same = known.Address == observed.Address && known.Identity == observed.Identity;
            return (same ? PinCheck.Match : PinCheck.Changed, known);
        }
    }

    public void Save(Guid profileId, ServerPin pin)
    {
        lock (_lock)
        {
            var all = Load();
            all[profileId] = pin;
            Write(all);
        }
    }

    // Oublie l'empreinte : la prochaine connexion réussie enregistrera le serveur joint
    public bool Forget(Guid profileId)
    {
        lock (_lock)
        {
            var all = Load();
            if (!all.Remove(profileId)) return false;
            Write(all);
            return true;
        }
    }

    // Identité IDr lisible et stable : « IPv4 203.0.113.1 », « FQDN vpn.example.com », sinon hexadécimal
    public static string DescribeIdentity(byte[]? idBody)
    {
        if (idBody is null || idBody.Length < 4) return "?";
        byte type = idBody[0];
        var data = idBody.AsSpan(4);
        return type switch
        {
            1 when data.Length == 4 => "IPv4 " + new IPAddress(data),
            5 when data.Length == 16 => "IPv6 " + new IPAddress(data),
            2 => "FQDN " + Encoding.ASCII.GetString(data),
            3 => "RFC822 " + Encoding.ASCII.GetString(data),
            _ => $"ID{type} " + Convert.ToHexString(data)
        };
    }

    // ------------------------------------------------------------------ fichier

    private Dictionary<Guid, ServerPin> Load()
    {
        if (!File.Exists(_path)) return new();
        try
        {
            return JsonSerializer.Deserialize<Dictionary<Guid, ServerPin>>(File.ReadAllText(_path)) ?? new();
        }
        catch (JsonException) { return new(); }   // fichier abîmé : on repart de zéro (TOFU)
    }

    private void Write(Dictionary<Guid, ServerPin> all)
    {
        string dir = Path.GetDirectoryName(_path)!;
        EnsureDirectory(dir);
        string tmp = _path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(all, new JsonSerializerOptions { WriteIndented = true }));
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.Move(tmp, _path, overwrite: true);
    }

    private void EnsureDirectory(string dir)
    {
        if (Directory.Exists(dir)) return;
        Directory.CreateDirectory(dir);
        if (!_secure) return;
        if (OperatingSystem.IsWindows())
        {
            // Seuls SYSTEM et les administrateurs : un utilisateur ne peut pas réécrire une empreinte
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
                sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            new DirectoryInfo(dir).SetAccessControl(sec);
        }
        else
        {
            File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }
}
