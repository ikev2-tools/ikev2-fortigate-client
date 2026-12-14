using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace FortiVpnClient.Core.Security;

// Ancien stockage (avant le coffre Windows) : psk.bin et eap.bin chiffrés DPAPI dans %AppData%\FortiVpnClient.
// Sert uniquement à importer ces secrets dans un profil, puis à supprimer les fichiers.
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public static class LegacySecretStore
{
    private static readonly string Dir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "FortiVpnClient");

    private static readonly string PskPath = Path.Combine(Dir, "psk.bin");
    private static readonly string EapPath = Path.Combine(Dir, "eap.bin");

    private static readonly byte[] PskEntropy = Encoding.UTF8.GetBytes("FortiVpnClient.PSK.v1");
    private static readonly byte[] EapEntropy = Encoding.UTF8.GetBytes("FortiVpnClient.EAP.v1");

    public static bool Exists => File.Exists(PskPath) && File.Exists(EapPath);

    // PSK telle qu'enregistrée à l'origine. À effacer après usage.
    public static byte[] LoadPsk() =>
        ProtectedData.Unprotect(File.ReadAllBytes(PskPath), PskEntropy, DataProtectionScope.CurrentUser);

    // Mot de passe en UTF-16LE (format attendu par MSCHAPv2). À effacer après usage.
    public static byte[] LoadPassword()
    {
        byte[] utf8 = ProtectedData.Unprotect(File.ReadAllBytes(EapPath), EapEntropy, DataProtectionScope.CurrentUser);
        char[] chars = Encoding.UTF8.GetChars(utf8);
        try
        {
            return Encoding.Unicode.GetBytes(chars);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
            Array.Clear(chars);
        }
    }

    // Supprime les deux fichiers (après import réussi dans le coffre)
    public static void Delete()
    {
        File.Delete(PskPath);
        File.Delete(EapPath);
        if (Directory.Exists(Dir) && !Directory.EnumerateFileSystemEntries(Dir).Any())
            Directory.Delete(Dir);
    }
}
