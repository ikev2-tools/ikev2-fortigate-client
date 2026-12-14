using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Security;

// Coffre-fort Windows (Gestionnaire d'identification, « Informations d'identification Windows »).
// Entrées génériques, chiffrées par Windows pour le compte courant, conservées sur ce PC uniquement.
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
internal static class WindowsCredentialVault
{
    private const int CredTypeGeneric = 1;
    private const int CredPersistLocalMachine = 2;   // ce PC, ce compte (pas d'itinérance)
    private const int ErrorNotFound = 1168;
    public const int MaxBlobSize = 5 * 512;          // CRED_MAX_CREDENTIAL_BLOB_SIZE

    // Écrit (ou remplace) une entrée. Le contenu est copié en mémoire non managée puis effacé.
    public static void Write(string target, string userName, ReadOnlySpan<byte> secret)
    {
        if (secret.Length > MaxBlobSize)
            throw new ArgumentException(Loc.T($"Donnée trop grande pour le coffre ({secret.Length} > {MaxBlobSize} octets).",
                                              $"Data too large for the vault ({secret.Length} > {MaxBlobSize} bytes)."));

        IntPtr blob = Marshal.AllocHGlobal(Math.Max(secret.Length, 1));
        try
        {
            unsafe { secret.CopyTo(new Span<byte>((void*)blob, secret.Length)); }

            var cred = new NativeCredential
            {
                Type = CredTypeGeneric,
                TargetName = target,
                UserName = userName,
                CredentialBlobSize = secret.Length,
                CredentialBlob = blob,
                Persist = CredPersistLocalMachine
            };
            if (!CredWrite(ref cred, 0))
                throw new Win32Exception(Marshal.GetLastWin32Error(), Loc.T("Écriture dans le coffre Windows impossible.", "Cannot write to the Windows vault."));
        }
        finally
        {
            unsafe { new Span<byte>((void*)blob, Math.Max(secret.Length, 1)).Clear(); }
            Marshal.FreeHGlobal(blob);
        }
    }

    // Lit une entrée. Renvoie null si elle n'existe pas. Le tableau renvoyé doit être effacé après usage.
    public static byte[]? Read(string target)
    {
        if (!CredRead(target, CredTypeGeneric, 0, out IntPtr p))
        {
            int err = Marshal.GetLastWin32Error();
            if (err == ErrorNotFound) return null;
            throw new Win32Exception(err, Loc.T("Lecture dans le coffre Windows impossible.", "Cannot read from the Windows vault."));
        }
        try
        {
            var cred = Marshal.PtrToStructure<NativeCredential>(p);
            var data = new byte[cred.CredentialBlobSize];
            if (cred.CredentialBlobSize > 0)
                Marshal.Copy(cred.CredentialBlob, data, 0, cred.CredentialBlobSize);
            return data;
        }
        finally
        {
            CredFree(p);
        }
    }

    // Présence d'une entrée, sans copier le secret en mémoire managée
    public static bool Exists(string target)
    {
        if (!CredRead(target, CredTypeGeneric, 0, out IntPtr p))
        {
            int err = Marshal.GetLastWin32Error();
            if (err == ErrorNotFound) return false;
            throw new Win32Exception(err, Loc.T("Lecture dans le coffre Windows impossible.", "Cannot read from the Windows vault."));
        }
        CredFree(p);
        return true;
    }

    public static void Delete(string target)
    {
        if (!CredDelete(target, CredTypeGeneric, 0))
        {
            int err = Marshal.GetLastWin32Error();
            if (err != ErrorNotFound)
                throw new Win32Exception(err, Loc.T("Suppression dans le coffre Windows impossible.", "Cannot delete from the Windows vault."));
        }
    }

    // Liste les noms d'entrées qui commencent par le préfixe donné
    public static List<string> ListTargets(string prefix)
    {
        var result = new List<string>();
        if (!CredEnumerate(prefix + "*", 0, out int count, out IntPtr list))
        {
            int err = Marshal.GetLastWin32Error();
            if (err == ErrorNotFound) return result;
            throw new Win32Exception(err, Loc.T("Lecture de la liste du coffre Windows impossible.", "Cannot read the Windows vault list."));
        }
        try
        {
            for (int i = 0; i < count; i++)
            {
                IntPtr item = Marshal.ReadIntPtr(list, i * IntPtr.Size);
                var cred = Marshal.PtrToStructure<NativeCredential>(item);
                if (cred.TargetName is not null)
                    result.Add(cred.TargetName);
            }
        }
        finally
        {
            CredFree(list);
        }
        return result;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NativeCredential
    {
        public int Flags;
        public int Type;
        public string TargetName;
        public string? Comment;
        public long LastWritten;
        public int CredentialBlobSize;
        public IntPtr CredentialBlob;
        public int Persist;
        public int AttributeCount;
        public IntPtr Attributes;
        public string? TargetAlias;
        public string? UserName;
    }

    [DllImport("advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredWrite(ref NativeCredential credential, int flags);

    [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredRead(string target, int type, int flags, out IntPtr credential);

    [DllImport("advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredDelete(string target, int type, int flags);

    [DllImport("advapi32.dll", EntryPoint = "CredEnumerateW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredEnumerate(string filter, int flags, out int count, out IntPtr credentials);

    [DllImport("advapi32.dll", SetLastError = false)]
    private static extern void CredFree(IntPtr buffer);
}
