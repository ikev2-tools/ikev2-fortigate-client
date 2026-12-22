using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using FortiVpnClient.Core.Updates;

// Signature des publications de FortiVpnClient (clé ECDSA P-256 hors ligne, sur le poste du mainteneur) :
//   dotnet run --project tools/ReleaseSigner -- keygen               crée la clé (refuse d'écraser), affiche la clé publique
//   dotnet run --project tools/ReleaseSigner -- pubkey               affiche la clé publique et son identifiant
//   dotnet run --project tools/ReleaseSigner -- sign <fichier>       écrit <fichier>.sig
//   dotnet run --project tools/ReleaseSigner -- verify <fichier> <sig> [cléPubliqueBase64]
//                                                                    sans clé : clés intégrées à l'application
//   dotnet run --project tools/ReleaseSigner -- backup <sortie.pem>  copie de sauvegarde chiffrée par phrase de passe
//   dotnet run --project tools/ReleaseSigner -- restore <entrée.pem> réimporte une sauvegarde
//
// La clé privée est stockée dans %USERPROFILE%\.fortivpnclient-signing\update-signing.key : PKCS#8 protégé par
// DPAPI (utilisateur courant), dossier accessible au seul utilisateur. Elle n'est jamais affichée ni journalisée.
// La sauvegarde est un PKCS#8 chiffré (AES-256-CBC, PBKDF2-SHA256 600 000 itérations), au format PEM.

namespace FortiVpnClient.ReleaseSigner;

internal static class Program
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("FortiVpnClient update signing key v1");
    private const int MinPassphraseLength = 16;
    private const int Pbkdf2Iterations = 600_000;
    private const long MaxSignedFileBytes = 1024 * 1024;

    private static string KeyDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".fortivpnclient-signing");

    private static string KeyPath => Path.Combine(KeyDirectory, "update-signing.key");

    private static int Main(string[] args)
    {
        try
        {
            return args switch
            {
                ["keygen"] => KeyGen(),
                ["pubkey"] => PubKey(),
                ["sign", var file] => Sign(file),
                ["verify", var file, var sig] => VerifyFile(file, sig, null),
                ["verify", var file, var sig, var key] => VerifyFile(file, sig, key),
                ["backup", var output] => Backup(output),
                ["restore", var input] => Restore(input),
                _ => Usage()
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or ArgumentException)
        {
            // Message seulement : jamais de contenu de clé
            Console.Error.WriteLine("Erreur : " + ex.Message);
            return 1;
        }
    }

    private static int Usage()
    {
        Console.Error.WriteLine("usage: keygen | pubkey | sign <file> | verify <file> <sig> [publicKeyBase64] | backup <out.pem> | restore <in.pem>");
        return 2;
    }

    // ------------------------------------------------------------------ clé

    private static int KeyGen()
    {
        if (File.Exists(KeyPath))
        {
            Console.Error.WriteLine($"Une clé existe déjà : {KeyPath} (jamais écrasée).");
            return 1;
        }
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        StoreKey(ecdsa);
        Console.WriteLine($"Clé créée : {KeyPath}");
        PrintPublic(ecdsa);
        Console.WriteLine();
        Console.WriteLine("Faites maintenant une sauvegarde hors ligne : dotnet run --project tools/ReleaseSigner -- backup <fichier.pem>");
        return 0;
    }

    private static int PubKey()
    {
        using var ecdsa = LoadKey();
        PrintPublic(ecdsa);
        return 0;
    }

    private static void PrintPublic(ECDsa ecdsa)
    {
        byte[] spki = ecdsa.ExportSubjectPublicKeyInfo();
        Console.WriteLine($"Identifiant : {UpdateSignature.KeyId(spki)}");
        Console.WriteLine($"Clé publique (SPKI base64) : {Convert.ToBase64String(spki)}");
        Console.WriteLine(ecdsa.ExportSubjectPublicKeyInfoPem());
        bool trusted = UpdateSignature.TrustedKeys.Contains(Convert.ToBase64String(spki));
        Console.WriteLine(trusted
            ? "Cette clé fait partie des clés de confiance de l'application."
            : "Cette clé n'est PAS encore dans UpdateSignature.TrustedKeys.");
    }

    // Écrit la clé privée protégée par DPAPI ; refuse d'écraser une clé existante
    private static void StoreKey(ECDsa ecdsa)
    {
        CreatePrivateDirectory(KeyDirectory);
        byte[] pkcs8 = ecdsa.ExportPkcs8PrivateKey();
        try
        {
            byte[] blob = ProtectedData.Protect(pkcs8, Entropy, DataProtectionScope.CurrentUser);
            using var file = new FileStream(KeyPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            file.Write(blob);
        }
        finally { CryptographicOperations.ZeroMemory(pkcs8); }
    }

    private static ECDsa LoadKey()
    {
        if (!File.Exists(KeyPath))
            throw new IOException($"Aucune clé de signature : {KeyPath} (keygen ou restore).");
        byte[] pkcs8 = ProtectedData.Unprotect(File.ReadAllBytes(KeyPath), Entropy, DataProtectionScope.CurrentUser);
        try
        {
            var ecdsa = ECDsa.Create();
            ecdsa.ImportPkcs8PrivateKey(pkcs8, out _);
            if (ecdsa.KeySize != 256) { ecdsa.Dispose(); throw new CryptographicException("La clé n'est pas une clé P-256."); }
            return ecdsa;
        }
        finally { CryptographicOperations.ZeroMemory(pkcs8); }
    }

    // Dossier réservé à l'utilisateur courant : héritage coupé, contrôle total pour lui seul
    private static void CreatePrivateDirectory(string path)
    {
        var user = WindowsIdentity.GetCurrent().User ?? throw new InvalidOperationException("utilisateur inconnu");
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(user);
        security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        var dir = new DirectoryInfo(path);
        if (dir.Exists) dir.SetAccessControl(security);
        else dir.Create(security);
    }

    // ------------------------------------------------------------------ signature

    private static int Sign(string path)
    {
        byte[] data = ReadBounded(path);
        using var ecdsa = LoadKey();
        byte[] spki = ecdsa.ExportSubjectPublicKeyInfo();
        if (!UpdateSignature.TrustedKeys.Contains(Convert.ToBase64String(spki)))
        {
            Console.Error.WriteLine("Refusé : cette clé n'est pas dans UpdateSignature.TrustedKeys (l'application refuserait la signature).");
            return 1;
        }
        byte[] der = ecdsa.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        byte[] sigFile = Encoding.ASCII.GetBytes(UpdateSignature.Format(UpdateSignature.KeyId(spki), der));

        // Contrôle avant écriture : la signature est acceptée par le code de l'application
        if (UpdateSignature.Verify(data, sigFile) != SignatureCheck.Valid)
        {
            Console.Error.WriteLine("Refusé : la signature produite n'est pas acceptée par la vérification de l'application.");
            return 1;
        }
        string output = path + ".sig";
        File.WriteAllBytes(output, sigFile);
        Console.WriteLine($"Signé : {output}");
        return 0;
    }

    private static int VerifyFile(string path, string sigPath, string? publicKey)
    {
        byte[] data = ReadBounded(path);
        var sigInfo = new FileInfo(sigPath);
        if (!sigInfo.Exists || sigInfo.Length > UpdateSignature.MaxFileBytes)
        {
            Console.Error.WriteLine("Signature absente ou trop grosse.");
            return 1;
        }
        byte[] sig = File.ReadAllBytes(sigPath);
        var result = publicKey is null
            ? UpdateSignature.Verify(data, sig)
            : UpdateSignature.Verify(data, sig, new[] { publicKey });
        Console.WriteLine(result == SignatureCheck.Valid ? "Signature valide." : $"Signature REFUSÉE ({result}).");
        return result == SignatureCheck.Valid ? 0 : 1;
    }

    private static byte[] ReadBounded(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw new IOException($"Fichier introuvable : {path}");
        if (info.Length > MaxSignedFileBytes) throw new IOException($"Fichier trop gros pour être signé : {path}");
        return File.ReadAllBytes(path);
    }

    // ------------------------------------------------------------------ sauvegarde

    private static int Backup(string output)
    {
        if (File.Exists(output)) { Console.Error.WriteLine($"Le fichier existe déjà : {output}"); return 1; }
        using var ecdsa = LoadKey();
        char[] pass = ReadPassphrase(confirm: true);
        try
        {
            var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, Pbkdf2Iterations);
            string pem = ecdsa.ExportEncryptedPkcs8PrivateKeyPem(pass, pbe);   // chiffré : rien de secret en clair
            using var file = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            using var writer = new StreamWriter(file, new UTF8Encoding(false));
            writer.Write(pem);
        }
        finally { Array.Clear(pass); }
        Console.WriteLine($"Sauvegarde chiffrée écrite : {output}");
        Console.WriteLine($"Identifiant de la clé : {UpdateSignature.KeyId(ecdsa.ExportSubjectPublicKeyInfo())}");
        Console.WriteLine("Rangez-la hors ligne (clé USB au coffre, etc.) et la phrase de passe séparément.");
        return 0;
    }

    private static int Restore(string input)
    {
        if (File.Exists(KeyPath)) { Console.Error.WriteLine($"Une clé existe déjà : {KeyPath} (jamais écrasée)."); return 1; }
        var info = new FileInfo(input);
        if (!info.Exists || info.Length > 16 * 1024) { Console.Error.WriteLine("Sauvegarde absente ou trop grosse."); return 1; }
        string pem = File.ReadAllText(input);
        char[] pass = ReadPassphrase(confirm: false);
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromEncryptedPem(pem, pass);
            if (ecdsa.KeySize != 256) { Console.Error.WriteLine("La sauvegarde ne contient pas une clé P-256."); return 1; }
            StoreKey(ecdsa);
            Console.WriteLine($"Clé restaurée : {KeyPath}");
            PrintPublic(ecdsa);
        }
        finally { Array.Clear(pass); }
        return 0;
    }

    // Phrase de passe saisie sans écho (console interactive obligatoire)
    private static char[] ReadPassphrase(bool confirm)
    {
        if (Console.IsInputRedirected) throw new IOException("Saisie de la phrase de passe impossible : console non interactive.");
        char[] first = Prompt(confirm ? $"Phrase de passe (au moins {MinPassphraseLength} caractères) : " : "Phrase de passe : ");
        if (!confirm) return first;
        if (first.Length < MinPassphraseLength)
        {
            Array.Clear(first);
            throw new ArgumentException($"Phrase de passe trop courte (au moins {MinPassphraseLength} caractères).");
        }
        char[] second = Prompt("Confirmation : ");
        try
        {
            if (!first.AsSpan().SequenceEqual(second))
            {
                Array.Clear(first);
                throw new ArgumentException("Les deux saisies sont différentes.");
            }
        }
        finally { Array.Clear(second); }
        return first;
    }

    private static char[] Prompt(string label)
    {
        Console.Write(label);
        var buffer = new char[256];
        int length = 0;
        try
        {
            while (true)
            {
                var key = Console.ReadKey(intercept: true);
                if (key.Key == ConsoleKey.Enter) break;
                if (key.Key == ConsoleKey.Backspace) { if (length > 0) buffer[--length] = '\0'; continue; }
                if (char.IsControl(key.KeyChar)) continue;
                if (length == buffer.Length) throw new ArgumentException("Phrase de passe trop longue.");
                buffer[length++] = key.KeyChar;
            }
            Console.WriteLine();
            return buffer[..length];
        }
        finally { Array.Clear(buffer); }
    }
}
