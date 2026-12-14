using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Tunnel;

// Chargement de wintun.dll (pilote du tunnel, chargé dans un processus administrateur ou SYSTEM).
// En version portable, le dossier de l'application peut être modifiable par l'utilisateur : avant de charger
// la DLL, on vérifie sa signature Authenticode (chaîne valide) et que le signataire est WireGuard LLC. Elle est
// ensuite chargée par son chemin complet, fichier verrouillé en écriture entre la vérification et le chargement,
// et les [DllImport] de WintunNative sont redirigés vers ce module précis.
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
internal static class WintunLoader
{
    public const string ExpectedSigner = "WireGuard LLC";
    private static readonly object Sync = new();
    private static IntPtr _handle;
    private static bool _resolverSet;

    public static string DefaultPath => Path.Combine(AppContext.BaseDirectory, "wintun.dll");

    // À appeler avant tout appel à WintunNative. Lève InvalidOperationException (message FR/EN) si la DLL
    // est absente ou si sa signature n'est pas celle de WireGuard.
    public static void EnsureLoaded()
    {
        lock (Sync)
        {
            if (_handle != IntPtr.Zero) return;

            // Résolveur posé d'abord : même si la vérification échoue, aucun [DllImport] ne pourra charger
            // wintun.dll par la recherche habituelle
            if (!_resolverSet)
            {
                NativeLibrary.SetDllImportResolver(typeof(WintunLoader).Assembly, Resolve);
                _resolverSet = true;
            }

            string path = DefaultPath;
            if (!File.Exists(path))
                throw new InvalidOperationException(Loc.T($"wintun.dll introuvable à côté de l'application ({path}). Réinstalle l'application.",
                                                          $"wintun.dll not found next to the application ({path}). Reinstall the application."));

            // Lecture seule partagée : personne ne peut remplacer ni renommer le fichier pendant la vérification et le chargement
            using (var lockStream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                string? problem = Verify(path, lockStream);
                if (problem is not null)
                    throw new InvalidOperationException(Loc.T(
                        $"wintun.dll refusée : {problem}. Le fichier a peut-être été remplacé : réinstalle l'application depuis une source sûre.",
                        $"wintun.dll refused: {problem}. The file may have been replaced: reinstall the application from a trusted source."));
                _handle = NativeLibrary.Load(path);
            }
        }
    }

    private static IntPtr Resolve(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (string.Equals(libraryName, WintunNative.Dll, StringComparison.OrdinalIgnoreCase)
            || string.Equals(libraryName, "wintun", StringComparison.OrdinalIgnoreCase))
        {
            lock (Sync)
            {
                if (_handle == IntPtr.Zero)
                    throw new InvalidOperationException(Loc.T("wintun.dll n'a pas été vérifiée avant usage.", "wintun.dll was not verified before use."));
                return _handle;
            }
        }
        return IntPtr.Zero;   // autres DLL : recherche habituelle (System32)
    }

    // null si la signature est valide et émise pour WireGuard LLC, sinon la raison du refus
    internal static string? Verify(string path, FileStream? openFile = null)
    {
        int status = VerifyAuthenticode(path, openFile);
        if (status != 0)
            return Loc.T($"signature Authenticode absente ou invalide (code 0x{status:X8})",
                         $"missing or invalid Authenticode signature (code 0x{status:X8})");
        string subject;
        bool expected;
        try
        {
            using var signer = X509Certificate.CreateFromSignedFile(path);
            using var cert = new X509Certificate2(signer);
            subject = cert.Subject;
            expected = IsExpectedSigner(cert.SubjectName);
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or IOException)
        {
            return Loc.T("signataire illisible", "unreadable signer");
        }
        return expected ? null
            : Loc.T($"signée par « {subject} » au lieu de {ExpectedSigner}", $"signed by \"{subject}\" instead of {ExpectedSigner}");
    }

    // Organisation (O) ou nom commun (CN) du signataire exactement égal à « WireGuard LLC »
    internal static bool IsExpectedSigner(X500DistinguishedName subject)
    {
        foreach (var rdn in subject.EnumerateRelativeDistinguishedNames())
        {
            if (rdn.HasMultipleElements) continue;
            string? oid = rdn.GetSingleElementType().Value;
            if ((oid == "2.5.4.10" || oid == "2.5.4.3") && rdn.GetSingleElementValue() == ExpectedSigner)
                return true;
        }
        return false;
    }

    // ------------------------------------------------------------------ WinVerifyTrust

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");   // WINTRUST_ACTION_GENERIC_VERIFY_V2
    private const uint WtdUiNone = 2, WtdRevokeNone = 0, WtdChoiceFile = 1;
    private const uint WtdStateActionVerify = 1, WtdStateActionClose = 2;
    private const uint WtdCacheOnlyUrlRetrieval = 0x1000;   // pas d'accès réseau (fonctionne hors ligne)

    private static int VerifyAuthenticode(string path, FileStream? openFile)
    {
        var fileInfo = new WinTrustFileInfo
        {
            Size = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            FilePath = path,
            File = openFile?.SafeFileHandle.DangerousGetHandle() ?? IntPtr.Zero,
        };
        IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pFile, false);
            var data = new WinTrustData
            {
                Size = (uint)Marshal.SizeOf<WinTrustData>(),
                UiChoice = WtdUiNone,
                RevocationChecks = WtdRevokeNone,
                UnionChoice = WtdChoiceFile,
                FileInfo = pFile,
                StateAction = WtdStateActionVerify,
                ProvFlags = WtdCacheOnlyUrlRetrieval,
            };
            Guid action = GenericVerifyV2;
            int result = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            data.StateAction = WtdStateActionClose;
            WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            return result;
        }
        finally
        {
            Marshal.DestroyStructure<WinTrustFileInfo>(pFile);
            Marshal.FreeHGlobal(pFile);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint Size;
        [MarshalAs(UnmanagedType.LPWStr)] public string FilePath;
        public IntPtr File;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint Size;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr FileInfo;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProvFlags;
        public uint UiContext;
        public IntPtr SignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WinTrustData data);
}
