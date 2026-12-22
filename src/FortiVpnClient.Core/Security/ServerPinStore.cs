using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using FortiVpnClient.Core.Localization;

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

// Le fichier d'empreintes existe mais ne peut pas être cru : illisible, JSON abîmé, lien symbolique, ou
// créé / modifiable par un autre compte que SYSTEM, les administrateurs ou root. La vérification échoue
// alors « fermée » (connexion bloquée) au lieu d'être sautée ; « Faire confiance » repart d'un fichier propre.
public sealed class ServerPinStoreUnreadableException : IOException
{
    public ServerPinStoreUnreadableException(string message, Exception? inner = null, bool corrupt = true) : base(message, inner) =>
        Corrupt = corrupt;

    // true : contenu qui ne peut pas être cru (JSON abîmé, lien, autre propriétaire) : « Faire confiance » peut repartir
    // d'un fichier propre. false : fichier simplement impossible à lire maintenant (partage, accès) : on ne le
    // réécrit jamais, pour ne pas perdre les empreintes des autres connexions.
    public bool Corrupt { get; }
}

// Empreintes connues, une par connexion (« trust on first use »).
// Ce qui est enregistré : l'adresse IP réellement jointe et l'identité IDr annoncée par le FortiGate, couverte
// par son AUTH PSK. L'empreinte est vérifiée après la preuve PSK et AVANT l'échange MSCHAPv2 ; elle n'est
// enregistrée qu'après une connexion complète (preuve MSCHAPv2 S= puis AUTH final basé sur le MSK).
// Ce qu'elle protège : une redirection vers une AUTRE adresse (DNS piégé, faux Wi-Fi qui envoie vers une autre
// IP) est bloquée avant l'envoi de la réponse MSCHAPv2, même si l'attaquant connaît la PSK.
// Ce qu'elle ne protège PAS : la PSK est commune à tous les utilisateurs du VPN. Un attaquant placé sur le
// chemin, qui intercepte le trafic vers la VRAIE adresse et connaît la PSK, peut annoncer la même IDr :
// l'empreinte correspond et il reçoit la réponse MSCHAPv2 (attaquable hors ligne) avant d'être démasqué par
// l'absence de S= valide. Seule une authentification du FortiGate par certificat fermerait ce cas.
//
// Stockage côté moteur (droits administrateur / root), jamais côté interface :
//   Windows : %ProgramData%\FortiVpnClient\server-pins.json. Dossier vérifié à chaque accès : pas de lien
//             (jonction, lien symbolique), propriétaire SYSTEM ou Administrateurs, droits réservés à ces deux
//             comptes. Un dossier créé d'avance par un autre compte est repris ; s'il ne peut pas l'être, refus.
//   Linux   : /etc/fortivpnclient/server-pins.json (0600, dossier et fichier appartenant à root)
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
        _path = Path.GetFullPath(path);
        _secure = secure;
    }

    // Lève ServerPinStoreUnreadableException (fichier présent mais pas digne de confiance) ou
    // UnauthorizedAccessException (dossier qui ne peut pas être sécurisé) : l'appelant doit alors bloquer.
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

    // Oublie l'empreinte de cette connexion seulement : la prochaine connexion réussie enregistrera le serveur joint.
    // Fichier abîmé ou modifié par un autre compte (Corrupt) : aucune de ses empreintes ne peut plus être crue (toutes
    // les connexions sont déjà bloquées) ; il est remplacé par un fichier vide et propre, l'ancien gardé en « .bak ».
    // Fichier impossible à lire pour l'instant (après plusieurs essais) : exception, rien n'est réécrit.
    public bool Forget(Guid profileId)
    {
        lock (_lock)
        {
            Dictionary<Guid, ServerPin> all;
            try
            {
                all = Load();
            }
            catch (ServerPinStoreUnreadableException ex) when (ex.Corrupt)
            {
                Write(new());
                return true;
            }
            if (!all.Remove(profileId)) return false;
            Write(all);
            return true;
        }
    }

    // Erreurs passagères (fichier ouvert par un autre processus, antivirus...) : quelques essais avant d'abandonner
    private const int ReadAttempts = 5;
    private static readonly TimeSpan RetryDelay = TimeSpan.FromMilliseconds(40);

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

    private string DirectoryPath => Path.GetDirectoryName(_path)!;

    private Dictionary<Guid, ServerPin> Load()
    {
        string dir = DirectoryPath;
        if (_secure && Directory.Exists(dir))
            SecureDirectory(dir);
        if (!File.Exists(_path)) return new();

        for (int attempt = 1; ; attempt++)
        {
            try
            {
                if (IsLink(new FileInfo(_path)))
                    throw new ServerPinStoreUnreadableException(Loc.T("le fichier d'empreintes est un lien", "the fingerprint file is a link"));
                if (_secure)
                    CheckFileTrusted(_path);
                var all = JsonSerializer.Deserialize<Dictionary<Guid, ServerPin>>(ReadText(_path)) ?? new();
                if (all.Values.Any(p => p is null || p.Server is null || p.Address is null || p.Identity is null))
                    throw new JsonException("null");
                return all;
            }
            catch (ServerPinStoreUnreadableException) { throw; }
            catch (Exception ex) when (ex is JsonException or NotSupportedException)
            {
                throw new ServerPinStoreUnreadableException(
                    Loc.T($"empreintes illisibles ({ex.GetType().Name})", $"fingerprints unreadable ({ex.GetType().Name})"), ex);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (ex is FileNotFoundException) return new();   // supprimé entre-temps
                if (attempt < ReadAttempts && ex is IOException)
                {
                    Thread.Sleep(RetryDelay * attempt);
                    continue;
                }
                throw new ServerPinStoreUnreadableException(
                    Loc.T($"fichier d'empreintes impossible à lire pour l'instant ({ex.GetType().Name}) : réessaie",
                          $"fingerprint file cannot be read right now ({ex.GetType().Name}): try again"), ex, corrupt: false);
            }
        }
    }

    // Lecture partagée en lecture seule : n'empêche pas un autre lecteur, et réussit pendant qu'un autre processus le lit
    private static string ReadText(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        using var reader = new StreamReader(fs);
        return reader.ReadToEnd();
    }

    // Remplace le fichier. Le contenu précédent (fichier ordinaire, pas un lien) est d'abord copié en « .bak ».
    private void Write(Dictionary<Guid, ServerPin> all)
    {
        string dir = DirectoryPath;
        EnsureDirectory(dir);

        byte[]? previous = null;
        try
        {
            var current = new FileInfo(_path);
            if (current.Exists && !IsLink(current))
                previous = File.ReadAllBytes(_path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* copie de secours impossible : on continue */ }
        if (previous is not null)
        {
            try { WriteAtomic(dir, _path + ".bak", previous); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }

        byte[] json = JsonSerializer.SerializeToUtf8Bytes(all, new JsonSerializerOptions { WriteIndented = true });
        WriteAtomic(dir, _path, json);
    }

    private void WriteAtomic(string dir, string path, byte[] content)
    {
        // Nom temporaire imprévisible, créé neuf (CreateNew) : impossible de le préparer d'avance (lien, fichier piégé)
        string tmp = Path.Combine(dir,
            $"{Path.GetFileNameWithoutExtension(_path)}.{Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant()}.tmp");
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;   // 600 dès la création
        try
        {
            using (var fs = new FileStream(tmp, options))
            {
                fs.Write(content);
                fs.Flush(flushToDisk: true);
            }
            if (_secure && OperatingSystem.IsWindows())
                SetAdministratorsOwner(new FileInfo(tmp));
            File.Move(tmp, path, overwrite: true);   // remplace l'entrée du dossier (jamais la cible d'un lien)
        }
        catch
        {
            try { File.Delete(tmp); } catch (Exception) { }
            throw;
        }
    }

    private void EnsureDirectory(string dir)
    {
        if (!Directory.Exists(dir))
        {
            if (!_secure)
                Directory.CreateDirectory(dir);
            else if (OperatingSystem.IsWindows())
                new DirectoryInfo(dir).Create(ProtectedDirectorySecurity());   // droits posés dès la création
            else
                Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        if (_secure)
            SecureDirectory(dir);   // vérifié même s'il vient d'être créé (un autre compte a pu le créer avant nous)
    }

    private static bool IsLink(FileSystemInfo info) =>
        (info.Attributes & FileAttributes.ReparsePoint) != 0 || info.LinkTarget is not null;

    private static string UnsafeDirectoryAdvice(string dir) => Loc.T(
        $"le dossier {dir} n'est pas sûr (créé ou modifié par un autre compte) et ne peut pas être repris. " +
        "Supprime-le en administrateur, puis reconnecte-toi.",
        $"the folder {dir} is not safe (created or modified by another account) and cannot be taken back. " +
        "Delete it as administrator, then reconnect.");

    // Dossier : jamais un lien ; Windows : propriétaire et droits réservés à SYSTEM et aux administrateurs (repris
    // si besoin) ; Linux : propriétaire root, pas d'écriture pour le groupe ni les autres.
    private static void SecureDirectory(string dir)
    {
        var info = new DirectoryInfo(dir);
        if (IsLink(info))
            throw new UnauthorizedAccessException(UnsafeDirectoryAdvice(dir) + Loc.T(" (lien ou jonction)", " (link or junction)"));
        if (OperatingSystem.IsWindows())
            SecureWindowsDirectory(info);
        else
            SecureUnixDirectory(dir);
    }

    // ------------------------------------------------------------------ Windows

    // Propriétés (et non champs statiques) : jamais évaluées sous Linux, où SecurityIdentifier n'existe pas
    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier LocalSystem => new(WellKnownSidType.LocalSystemSid, null);
    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier Administrators => new(WellKnownSidType.BuiltinAdministratorsSid, null);

    [SupportedOSPlatform("windows")]
    private static bool IsTrusted(IdentityReference? sid) => sid is not null && (sid.Equals(LocalSystem) || sid.Equals(Administrators));

    // Propriétaire SYSTEM ou Administrateurs, et aucune entrée d'accès pour un autre compte.
    // requireProtected : les droits ne doivent pas être hérités du dossier parent (ProgramData est ouvert aux utilisateurs).
    [SupportedOSPlatform("windows")]
    internal static bool IsTrustedSecurity(FileSystemSecurity sec, bool requireProtected)
    {
        if (!IsTrusted(sec.GetOwner(typeof(SecurityIdentifier))))
            return false;
        if (requireProtected && !sec.AreAccessRulesProtected)
            return false;
        foreach (FileSystemAccessRule rule in sec.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
            if (!IsTrusted(rule.IdentityReference))
                return false;
        return true;
    }

    [SupportedOSPlatform("windows")]
    internal static DirectorySecurity ProtectedDirectorySecurity()
    {
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { LocalSystem, Administrators })
            sec.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        return sec;
    }

    [SupportedOSPlatform("windows")]
    private static void SecureWindowsDirectory(DirectoryInfo info)
    {
        const AccessControlSections sections = AccessControlSections.Owner | AccessControlSections.Access;
        if (IsTrustedSecurity(info.GetAccessControl(sections), requireProtected: true))
            return;

        // Dossier créé d'avance par un autre compte, ou droits élargis : on le reprend (propriétaire Administrateurs,
        // puis droits protégés SYSTEM + Administrateurs, sans aucune autre entrée)
        try
        {
            using (TokenPrivileges.Enable("SeTakeOwnershipPrivilege", "SeRestorePrivilege"))
            {
                var owner = new DirectorySecurity();
                owner.SetOwner(Administrators);
                info.SetAccessControl(owner);
                info.SetAccessControl(ProtectedDirectorySecurity());
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or InvalidOperationException)
        {
            throw new UnauthorizedAccessException(UnsafeDirectoryAdvice(info.FullName), ex);
        }
        if (!IsTrustedSecurity(info.GetAccessControl(sections), requireProtected: true))
            throw new UnauthorizedAccessException(UnsafeDirectoryAdvice(info.FullName));
    }

    [SupportedOSPlatform("windows")]
    private static void SetAdministratorsOwner(FileInfo file)
    {
        var owner = new FileSecurity();
        owner.SetOwner(Administrators);
        file.SetAccessControl(owner);
    }

    // Fichier écrit par un autre compte que SYSTEM / Administrateurs (avant que le dossier ne soit repris), ou
    // modifiable par un autre compte : son contenu ne peut pas être cru.
    private static void CheckFileTrusted(string path)
    {
        bool trusted;
        if (OperatingSystem.IsWindows())
        {
            trusted = IsTrustedSecurity(new FileInfo(path).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access),
                requireProtected: false);
        }
        else
        {
            const UnixFileMode othersWrite = UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;
            trusted = (File.GetUnixFileMode(path) & othersWrite) == 0 && UnixOwner(path) is null or 0;
        }
        if (!trusted)
            throw new ServerPinStoreUnreadableException(Loc.T("le fichier d'empreintes a été créé ou peut être modifié par un autre compte",
                                                              "the fingerprint file was created by, or is writable by, another account"));
    }

    // ------------------------------------------------------------------ Linux

    [UnsupportedOSPlatform("windows")]
    private static void SecureUnixDirectory(string dir)
    {
        if (UnixOwner(dir) is uint uid and not 0)
            throw new UnauthorizedAccessException(Loc.T($"le dossier {dir} n'appartient pas à root (uid {uid}) : refusé",
                                                         $"the folder {dir} is not owned by root (uid {uid}): refused"));
        const UnixFileMode othersWrite = UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;
        var mode = File.GetUnixFileMode(dir);
        if ((mode & othersWrite) != 0)
            File.SetUnixFileMode(dir, mode & ~othersWrite);
    }

    // Propriétaire (uid) sans suivre les liens. null : statx indisponible (glibc < 2.28), vérification impossible
    internal static uint? UnixOwner(string path)
    {
        if (OperatingSystem.IsWindows()) return null;
        const int AtFdCwd = -100, AtSymlinkNoFollow = 0x100;
        const uint StatxUid = 0x8;
        var buf = new byte[256];   // struct statx : même disposition sur toutes les architectures, stx_uid à l'offset 20
        try
        {
            if (statx(AtFdCwd, path, AtSymlinkNoFollow, StatxUid, buf) != 0)
                throw new IOException(Loc.T($"statx impossible sur {path} (erreur {Marshal.GetLastWin32Error()})",
                                            $"statx failed on {path} (error {Marshal.GetLastWin32Error()})"));
        }
        catch (EntryPointNotFoundException) { return null; }
        return BitConverter.ToUInt32(buf, 20);
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int statx(int dirfd, string path, int flags, uint mask, byte[] buf);
}

// Active des privilèges du jeton du processus le temps d'une opération, puis remet l'état précédent.
// Privilège absent du jeton : ignoré (l'opération échouera d'elle-même si elle en avait besoin).
[SupportedOSPlatform("windows")]
internal sealed class TokenPrivileges : IDisposable
{
    private const uint TokenAdjustPrivileges = 0x20, TokenQuery = 0x8, SePrivilegeEnabled = 0x2;
    private readonly IntPtr _token;
    private readonly List<long> _enabled = new();

    private TokenPrivileges(IntPtr token) => _token = token;

    public static TokenPrivileges Enable(params string[] names)
    {
        if (!OpenProcessToken(GetCurrentProcess(), TokenAdjustPrivileges | TokenQuery, out IntPtr token))
            return new TokenPrivileges(IntPtr.Zero);
        var result = new TokenPrivileges(token);
        foreach (string name in names)
        {
            if (!LookupPrivilegeValue(null, name, out long luid)) continue;
            var tp = new TokenPrivilege { Count = 1, Luid = luid, Attributes = SePrivilegeEnabled };
            var previous = new TokenPrivilege();
            if (AdjustTokenPrivileges(token, false, ref tp, (uint)Marshal.SizeOf<TokenPrivilege>(), ref previous, out _)
                && Marshal.GetLastWin32Error() == 0 && previous.Count == 1 && (previous.Attributes & SePrivilegeEnabled) == 0)
                result._enabled.Add(luid);   // il était désactivé : à désactiver de nouveau
        }
        return result;
    }

    public void Dispose()
    {
        if (_token == IntPtr.Zero) return;
        foreach (long luid in _enabled)
        {
            var tp = new TokenPrivilege { Count = 1, Luid = luid, Attributes = 0 };
            var ignored = new TokenPrivilege();
            AdjustTokenPrivileges(_token, false, ref tp, (uint)Marshal.SizeOf<TokenPrivilege>(), ref ignored, out _);
        }
        CloseHandle(_token);
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct TokenPrivilege
    {
        public uint Count;
        public long Luid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "LookupPrivilegeValueW")]
    private static extern bool LookupPrivilegeValue(string? system, string name, out long luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivilege newState,
        uint bufferLength, ref TokenPrivilege previousState, out uint returnLength);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
