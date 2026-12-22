using System.Text;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Cli;

// Export et import des connexions au format maison « .fvpn » (fichier chiffré par un mot de passe).
// Le fichier contient tout, secrets compris : réutilisable sur une autre machine (Windows ou Linux).
//
// Export and import of connections in the home-made « .fvpn » format (file encrypted with a password).
// The file holds everything, including secrets: reusable on another machine (Windows or Linux).
[System.Runtime.Versioning.SupportedOSPlatform("linux")]
internal static class Transfer
{
    // sudo fortivpn export <nom> <fichier.fvpn>
    public static int Export(string[] args)
    {
        if (args.Length < 3)
            throw new CliException(Loc.T("Utilisation : sudo fortivpn export <nom> <fichier.fvpn>",
                                         "Usage: sudo fortivpn export <name> <file.fvpn>"));
        string name = args[1];
        string path = EnsureExtension(string.Join(' ', args.Skip(2)));

        var profile = Program.Find(name);
        if (!ProfileStore.HasPsk(profile.Id) || !ProfileStore.HasPassword(profile.Id))
            throw new CliException(Loc.T("Cette connexion n'a pas encore sa PSK et son mot de passe : complète-la (fortivpn edit) avant de l'exporter.",
                                         "This connection does not have its PSK and password yet: complete it (fortivpn edit) before exporting it."));

        string passphrase = AskNewPassphrase();

        byte[]? psk = null, pwd = null;
        try
        {
            psk = ProfileStore.LoadPsk(profile.Id);
            pwd = ProfileStore.LoadPassword(profile.Id);
            var item = new ExchangeItem { Profile = profile, Psk = psk, PasswordUtf16 = pwd };
            byte[] file = ProfileExchange.Export(new[] { item }, passphrase);
            WriteNewPrivateFile(path, file);
        }
        finally
        {
            if (psk is not null) Array.Clear(psk);
            if (pwd is not null) Array.Clear(pwd);
        }
        Console.WriteLine(Loc.T($"Connexion « {profile.Name} » exportée dans {path} (fichier chiffré).",
                                $"Connection \"{profile.Name}\" exported to {path} (encrypted file)."));
        return 0;
    }

    // sudo fortivpn import <fichier.fvpn>
    public static int Import(string[] args)
    {
        if (args.Length < 2)
            throw new CliException(Loc.T("Utilisation : sudo fortivpn import <fichier.fvpn>",
                                         "Usage: sudo fortivpn import <file.fvpn>"));
        string path = string.Join(' ', args.Skip(1));
        if (!File.Exists(path))
            throw new CliException(Loc.T($"Fichier introuvable : {path}", $"File not found: {path}"));

        byte[] bytes = File.ReadAllBytes(path);
        string passphrase = AskPassphrase(Loc.T("Mot de passe du fichier", "File password"));

        IReadOnlyList<ExchangeItem> items;
        try { items = ProfileExchange.Import(bytes, passphrase); }
        catch (Exception ex) { throw new CliException(ex.Message); }

        int ok = 0;
        var errors = new List<string>();
        try
        {
            foreach (var it in items)
            {
                var e = ProfileStore.SaveWithSecrets(it.Profile, it.Psk, it.PasswordUtf16);
                if (e.Count == 0) { ok++; Console.WriteLine(Loc.T($"Importée : {it.Profile.Name}", $"Imported: {it.Profile.Name}")); }
                else errors.AddRange(e.Select(x => Loc.T($"{it.Profile.Name} : {x}", $"{it.Profile.Name}: {x}")));
            }
        }
        finally { foreach (var it in items) it.Wipe(); }

        if (errors.Count > 0)
            Console.Error.WriteLine(string.Join(Environment.NewLine, errors));
        Console.WriteLine(Loc.T($"{ok} connexion(s) importée(s) avec leurs secrets.", $"{ok} connection(s) imported with their secrets."));
        return errors.Count > 0 && ok == 0 ? 1 : 0;
    }

    // Écrit le fichier exporté en root, sans jamais suivre un lien ni écraser un fichier existant :
    // création exclusive (O_CREAT|O_EXCL : échoue si le nom existe, lien compris), droits 600 dès la création.
    // Lancé avec sudo : le fichier est donné au compte qui a tapé la commande (SUDO_UID / SUDO_GID), sinon il ne
    // pourrait pas le lire. fchown sur le fichier ouvert : jamais sur un chemin qui pourrait être remplacé entre-temps.
    private static void WriteNewPrivateFile(string path, byte[] content)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
        };
        FileStream fs;
        try { fs = new FileStream(path, options); }
        catch (IOException) when (File.Exists(path) || Directory.Exists(path) || new FileInfo(path).LinkTarget is not null)
        {
            throw new CliException(Loc.T($"{path} existe déjà : choisis un autre nom (le fichier n'est jamais écrasé).",
                                         $"{path} already exists: choose another name (the file is never overwritten)."));
        }
        using (fs)
        {
            if (SudoOwner() is { } owner && fchown(fs.SafeFileHandle.DangerousGetHandle().ToInt32(), owner.Uid, owner.Gid) != 0)
                Console.Error.WriteLine(Loc.T($"Attention : {path} appartient à root (changement de propriétaire impossible).",
                                              $"Warning: {path} belongs to root (cannot change its owner)."));
            fs.Write(content);
            fs.Flush(flushToDisk: true);
        }
    }

    // Compte qui a lancé sudo (variables posées par sudo). null : pas lancé par sudo, ou valeurs invalides.
    private static (uint Uid, uint Gid)? SudoOwner()
    {
        if (!uint.TryParse(Environment.GetEnvironmentVariable("SUDO_UID"), out uint uid) || uid == 0) return null;
        if (!uint.TryParse(Environment.GetEnvironmentVariable("SUDO_GID"), out uint gid)) return null;
        return (uid, gid);
    }

    [System.Runtime.InteropServices.DllImport("libc", SetLastError = true)]
    private static extern int fchown(int fd, uint owner, uint group);

    private static string EnsureExtension(string path) =>
        path.EndsWith(ProfileExchange.FileExtension, StringComparison.OrdinalIgnoreCase) ? path : path + ProfileExchange.FileExtension;

    // Demande deux fois le mot de passe (export) et vérifie qu'ils correspondent
    private static string AskNewPassphrase()
    {
        while (true)
        {
            int min = ProfileExchange.MinPassphraseLength;
            string a = AskPassphrase(Loc.T($"Mot de passe pour protéger le fichier ({min} caractères minimum)", $"Password to protect the file ({min} characters minimum)"));
            if (ProfileExchange.PassphraseProblem(a) is { } problem)
            {
                Console.Error.WriteLine(problem);
                continue;
            }
            string b = AskPassphrase(Loc.T("Confirme le mot de passe", "Confirm the password"));
            if (a == b) return a;
            Console.Error.WriteLine(Loc.T("Les deux mots de passe ne correspondent pas.", "The two passwords do not match."));
        }
    }

    // Lit un mot de passe sans écho et le renvoie en chaîne (nécessaire pour dériver la clé)
    private static string AskPassphrase(string label)
    {
        byte[]? bytes = Prompt.Secret(label, Encoding.UTF8);
        if (bytes is null) return "";
        try { return Encoding.UTF8.GetString(bytes); }
        finally { Array.Clear(bytes); }
    }
}
