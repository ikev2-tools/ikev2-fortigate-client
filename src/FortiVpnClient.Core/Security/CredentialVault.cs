using System;
using System.Collections.Generic;

namespace FortiVpnClient.Core.Security;

// Coffre des profils et des secrets, selon le système :
//  - Windows : Gestionnaire d'identification (chiffré par Windows pour le compte courant) ;
//  - Linux : fichiers réservés à root dans /etc/fortivpnclient/vault (comme /etc/wireguard).
public static class CredentialVault
{
    public const int MaxBlobSize = 5 * 512;   // limite Windows, appliquée partout pour garder le même comportement

    public static void Write(string target, string userName, ReadOnlySpan<byte> secret)
    {
        if (OperatingSystem.IsWindows()) WindowsCredentialVault.Write(target, userName, secret);
        else FileVault.Machine.Write(target, secret);
    }

    public static byte[]? Read(string target) =>
        OperatingSystem.IsWindows() ? WindowsCredentialVault.Read(target) : FileVault.Machine.Read(target);

    public static bool Exists(string target) =>
        OperatingSystem.IsWindows() ? WindowsCredentialVault.Exists(target) : FileVault.Machine.Exists(target);

    public static void Delete(string target)
    {
        if (OperatingSystem.IsWindows()) WindowsCredentialVault.Delete(target);
        else FileVault.Machine.Delete(target);
    }

    public static List<string> ListTargets(string prefix) =>
        OperatingSystem.IsWindows() ? WindowsCredentialVault.ListTargets(prefix) : FileVault.Machine.ListTargets(prefix);

    // Nom du coffre pour les messages
    public static string DisplayName => OperatingSystem.IsWindows()
        ? Localization.Loc.T("coffre Windows", "Windows vault")
        : FileVault.SystemDirectory;
}
