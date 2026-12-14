using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Profiles;

// Une connexion exportée : le profil ET ses secrets. Les tableaux sont effacés par Wipe() après usage.
// FR: profil + PSK + mot de passe (UTF-16LE) d'une connexion.
// EN: profile + PSK + password (UTF-16LE) of one connection.
public sealed class ExchangeItem
{
    public required VpnProfile Profile { get; init; }
    public required byte[] Psk { get; init; }
    public required byte[] PasswordUtf16 { get; init; }

    public void Wipe()
    {
        Array.Clear(Psk);
        Array.Clear(PasswordUtf16);
    }
}

// Export et import des connexions au format maison « .fvpn » : un fichier chiffré par un mot de passe
// choisi par l'utilisateur (comme le .conf de FortiClient). Contient tout (serveur, réseaux, PSK,
// identifiant, mot de passe), donc réutilisable tel quel sur une autre machine. Sans le bon mot de
// passe, le fichier est illisible : les secrets ne sont JAMAIS écrits en clair sur le disque.
//
// Export and import of connections in the home-made « .fvpn » format: a file encrypted with a
// passphrase chosen by the user (like FortiClient's .conf). It holds everything (server, networks,
// PSK, username, password), so it can be reused as-is on another machine. Without the correct
// passphrase the file is unreadable: secrets are NEVER written to disk in clear text.
public static class ProfileExchange
{
    public const string FileExtension = ".fvpn";

    // En-tête : « FVPNBK » + version. Le format peut évoluer sans casser les anciens fichiers.
    private static readonly byte[] Magic = "FVPNBK"u8.ToArray();
    private const byte FormatVersion = 1;

    private const int SaltSize = 16;
    private const int NonceSize = 12;   // AES-GCM
    private const int TagSize = 16;     // AES-GCM
    private const int KeySize = 32;     // AES-256
    private const int Iterations = 600_000;   // PBKDF2-SHA256 (recommandation OWASP 2023)
    private const int HeaderSize = 6 + 1 + SaltSize + 4 + NonceSize;   // magic + version + salt + iter + nonce

    private const int MaxFileBytes = 4 * 1024 * 1024;   // garde-fou à la lecture (un .fvpn réel fait quelques Ko)

    private static readonly JsonSerializerOptions Json = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    // Contenu en clair du fichier (avant chiffrement). Les secrets sont en base64 dans le JSON.
    private sealed class Bundle
    {
        public int Version { get; set; } = 1;
        public DateTimeOffset ExportedAt { get; set; } = DateTimeOffset.UtcNow;
        public List<BundleItem> Connections { get; set; } = new();
    }

    private sealed class BundleItem
    {
        public VpnProfile Profile { get; set; } = new();
        public byte[] Psk { get; set; } = Array.Empty<byte>();            // base64
        public byte[] PasswordUtf16 { get; set; } = Array.Empty<byte>();  // base64
    }

    // Mot de passe de protection d'un export : 12 caractères au moins, et pas un seul caractère répété
    // (le fichier contient les secrets et peut être attaqué hors ligne). Vérifié ici, donc aussi par le
    // service Linux qui construit le fichier. L'import accepte tous les anciens fichiers, quel que soit leur mot de passe.
    public const int MinPassphraseLength = 12;

    // null si le mot de passe convient pour un export, sinon la raison (texte pour l'utilisateur)
    public static string? PassphraseProblem(string? passphrase)
    {
        if (string.IsNullOrEmpty(passphrase))
            return Loc.T("Le mot de passe de protection est obligatoire.", "The protection password is required.");
        if (passphrase.Length < MinPassphraseLength)
            return Loc.T($"Choisis un mot de passe d'au moins {MinPassphraseLength} caractères.", $"Choose a password of at least {MinPassphraseLength} characters.");
        if (passphrase.All(ch => ch == passphrase[0]))
            return Loc.T("Ce mot de passe est trop simple : un seul caractère répété.", "This password is too simple: a single repeated character.");
        return null;
    }

    // Chiffre les connexions dans un fichier .fvpn protégé par « passphrase ». Les secrets fournis ne
    // sont PAS effacés ici (l'appelant les possède). Lève ArgumentException si le mot de passe ne convient pas.
    public static byte[] Export(IReadOnlyList<ExchangeItem> items, string passphrase)
    {
        if (items is null || items.Count == 0)
            throw new ArgumentException(Loc.T("Aucune connexion à exporter.", "No connection to export."));
        if (PassphraseProblem(passphrase) is { } problem)
            throw new ArgumentException(problem);

        var bundle = new Bundle();
        foreach (var it in items)   // propriétaire : propre à cet ordinateur, jamais exporté
            bundle.Connections.Add(new BundleItem { Profile = it.Profile.CopyWithoutOwner(), Psk = it.Psk, PasswordUtf16 = it.PasswordUtf16 });

        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(bundle, Json);
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
        byte[] passBytes = Encoding.UTF8.GetBytes(passphrase);
        byte[] key;
        try { key = Rfc2898DeriveBytes.Pbkdf2(passBytes, salt, Iterations, HashAlgorithmName.SHA256, KeySize); }
        finally { CryptographicOperations.ZeroMemory(passBytes); }

        try
        {
            byte[] file = new byte[HeaderSize + plaintext.Length + TagSize];
            int o = 0;
            Magic.CopyTo(file, o); o += Magic.Length;
            file[o++] = FormatVersion;
            salt.CopyTo(file, o); o += SaltSize;
            BinaryPrimitives.WriteInt32BigEndian(file.AsSpan(o), Iterations); o += 4;
            nonce.CopyTo(file, o); o += NonceSize;

            // Les octets d'en-tête servent de « données associées » : modifier l'en-tête invalide le déchiffrement.
            var header = file.AsSpan(0, HeaderSize);
            var cipher = file.AsSpan(o, plaintext.Length);
            var tag = file.AsSpan(o + plaintext.Length, TagSize);

            using var gcm = new AesGcm(key, TagSize);
            gcm.Encrypt(nonce, plaintext, cipher, tag, header);
            return file;
        }
        finally
        {
            Array.Clear(plaintext);
            Array.Clear(key);
        }
    }

    // Déchiffre un fichier .fvpn. Lève FormatException (fichier invalide) ou
    // InvalidOperationException (mauvais mot de passe / fichier abîmé). L'appelant appelle Wipe() sur chaque item.
    public static IReadOnlyList<ExchangeItem> Import(byte[] file, string passphrase)
    {
        if (file is null || file.Length > MaxFileBytes)
            throw new FormatException(Loc.T("Fichier .fvpn illisible ou trop volumineux.", "Unreadable or oversized .fvpn file."));
        if (file.Length < HeaderSize + TagSize)
            throw new FormatException(Loc.T("Ce n'est pas un fichier d'export FortiVpnClient (.fvpn).", "This is not a FortiVpnClient export file (.fvpn)."));

        int o = 0;
        if (!file.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            throw new FormatException(Loc.T("Ce n'est pas un fichier d'export FortiVpnClient (.fvpn).", "This is not a FortiVpnClient export file (.fvpn)."));
        o += Magic.Length;

        byte version = file[o++];
        if (version != FormatVersion)
            throw new FormatException(Loc.T($"Version de fichier .fvpn non gérée ({version}).", $"Unsupported .fvpn file version ({version})."));

        byte[] salt = file.AsSpan(o, SaltSize).ToArray(); o += SaltSize;
        int iterations = BinaryPrimitives.ReadInt32BigEndian(file.AsSpan(o)); o += 4;
        // La version 1 écrit toujours ce nombre d'itérations : toute autre valeur vient d'un fichier modifié
        // (par ex. abaissée pour accélérer une attaque, ou énorme pour bloquer le service). Message générique.
        if (iterations != Iterations)
            throw new InvalidOperationException(WrongPassphraseOrCorrupted());
        byte[] nonce = file.AsSpan(o, NonceSize).ToArray(); o += NonceSize;

        int cipherLen = file.Length - HeaderSize - TagSize;
        if (cipherLen <= 0)
            throw new FormatException(Loc.T("Fichier .fvpn vide.", "Empty .fvpn file."));

        byte[] passBytes = Encoding.UTF8.GetBytes(passphrase ?? "");
        byte[] key;
        try { key = Rfc2898DeriveBytes.Pbkdf2(passBytes, salt, iterations, HashAlgorithmName.SHA256, KeySize); }
        finally { CryptographicOperations.ZeroMemory(passBytes); }
        byte[] plaintext = new byte[cipherLen];
        try
        {
            var header = file.AsSpan(0, HeaderSize);
            var cipher = file.AsSpan(o, cipherLen);
            var tag = file.AsSpan(o + cipherLen, TagSize);

            using var gcm = new AesGcm(key, TagSize);
            try { gcm.Decrypt(nonce, cipher, tag, plaintext, header); }
            catch (AuthenticationTagMismatchException)
            {
                throw new InvalidOperationException(WrongPassphraseOrCorrupted());
            }

            Bundle? bundle;
            try { bundle = JsonSerializer.Deserialize<Bundle>(plaintext, Json); }
            catch (JsonException)
            {
                throw new InvalidOperationException(Loc.T("Contenu du fichier .fvpn illisible.", "Unreadable .fvpn file content."));
            }
            if (bundle is null || bundle.Connections.Count == 0)
                throw new InvalidOperationException(Loc.T("Aucune connexion dans ce fichier .fvpn.", "No connection in this .fvpn file."));

            var items = new List<ExchangeItem>(bundle.Connections.Count);
            foreach (var b in bundle.Connections)
            {
                b.Profile.Id = Guid.NewGuid();   // nouvel identifiant : ne jamais écraser une connexion existante
                b.Profile.Owner = null;          // propriétaire fixé par celui qui importe, jamais par le fichier
                items.Add(new ExchangeItem { Profile = b.Profile, Psk = b.Psk, PasswordUtf16 = b.PasswordUtf16 });
            }
            return items;
        }
        finally
        {
            Array.Clear(plaintext);
            Array.Clear(key);
        }
    }

    private static string WrongPassphraseOrCorrupted() => Loc.T(
        "Mot de passe incorrect, ou fichier .fvpn abîmé.",
        "Wrong password, or corrupted .fvpn file.");
}
