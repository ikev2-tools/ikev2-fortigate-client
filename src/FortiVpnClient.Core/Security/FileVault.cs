using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Security;

// Coffre Linux : un fichier par entrée, dans un dossier réservé à root (droits 700, fichiers 600).
// C'est le modèle de /etc/wireguard ou /etc/ipsec.secrets : sans trousseau de session (le service tourne
// sous root, hors de toute session graphique), la protection repose sur les droits du système.
// Écriture atomique (fichier temporaire puis renommage) : jamais de fichier à moitié écrit.
public sealed class FileVault
{
    public const string SystemDirectory = "/etc/fortivpnclient/vault";
    public static readonly FileVault Machine = new(SystemDirectory);

    private const UnixFileMode DirPermissions = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode FilePermissions = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const string Extension = ".secret";

    public string Directory { get; }

    public FileVault(string directory) => Directory = directory;

    public void Write(string target, ReadOnlySpan<byte> secret)
    {
        if (secret.Length > CredentialVault.MaxBlobSize)
            throw new ArgumentException(Loc.T($"Donnée trop grande pour le coffre ({secret.Length} > {CredentialVault.MaxBlobSize} octets).",
                                              $"Data too large for the vault ({secret.Length} > {CredentialVault.MaxBlobSize} bytes)."));

        EnsureDirectory();
        string path = PathFor(target);
        string temp = path + ".tmp";
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = FilePermissions;   // créé directement en 600 : jamais lisible par d'autres
        using (var fs = new FileStream(temp, options))
        {
            fs.Write(secret);
            fs.Flush(flushToDisk: true);
        }
        File.Move(temp, path, overwrite: true);
    }

    public byte[]? Read(string target)
    {
        string path = PathFor(target);
        if (!File.Exists(path)) return null;
        CheckPermissions(path);
        return File.ReadAllBytes(path);
    }

    public bool Exists(string target) => File.Exists(PathFor(target));

    public void Delete(string target)
    {
        string path = PathFor(target);
        if (!File.Exists(path)) return;
        // Écrasement avant suppression (limité sur SSD/journalisé, mais sans coût)
        try
        {
            long len = new FileInfo(path).Length;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
                fs.Write(new byte[len]);
        }
        catch (IOException) { }
        File.Delete(path);
    }

    public List<string> ListTargets(string prefix)
    {
        if (!System.IO.Directory.Exists(Directory)) return new List<string>();
        return System.IO.Directory.EnumerateFiles(Directory, "*" + Extension)
            .Select(f => Uri.UnescapeDataString(Path.GetFileNameWithoutExtension(f)))
            .Where(t => t.StartsWith(prefix, StringComparison.Ordinal))
            .OrderBy(t => t, StringComparer.Ordinal)
            .ToList();
    }

    // Nom de fichier réversible et sans séparateur : « FortiVpnClient:psk:<id> » -> « FortiVpnClient%3Apsk%3A<id>.secret »
    internal string PathFor(string target)
    {
        if (string.IsNullOrEmpty(target)) throw new ArgumentException(Loc.T("Entrée de coffre vide.", "Empty vault entry."));
        string name = Uri.EscapeDataString(target);
        if (name.Contains('/') || name.Contains('\\') || name is "." or "..")
            throw new ArgumentException(Loc.T("Nom d'entrée invalide.", "Invalid entry name."));
        return Path.Combine(Directory, name + Extension);
    }

    private void EnsureDirectory()
    {
        if (OperatingSystem.IsWindows())
        {
            System.IO.Directory.CreateDirectory(Directory);
            return;
        }
        if (!System.IO.Directory.Exists(Directory))
            System.IO.Directory.CreateDirectory(Directory, DirPermissions);
        CheckPermissions(Directory);
    }

    // Refuse un coffre lisible ou modifiable par d'autres que son propriétaire
    private static void CheckPermissions(string path)
    {
        if (OperatingSystem.IsWindows()) return;
        var mode = File.GetUnixFileMode(path);
        const UnixFileMode others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                                  | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        if ((mode & others) != 0)
            throw new UnauthorizedAccessException(
                Loc.T($"Droits trop ouverts sur {path} : accessible à d'autres comptes. Corrige avec « sudo chmod -R go-rwx {SystemDirectory} ».",
                      $"Permissions too open on {path}: accessible to other accounts. Fix with \"sudo chmod -R go-rwx {SystemDirectory}\"."));
    }
}
