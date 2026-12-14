using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace FortiVpnClient.Core.Ike;

// Valeurs explicites : elles sont enregistrées telles quelles dans le coffre (JSON numérique).
// Ne jamais renuméroter.
public enum EncryptionAlgorithm
{
    Aes128Cbc = 1,
    Aes192Cbc = 2,
    Aes256Cbc = 3,
    Aes128Gcm = 4,
    Aes256Gcm = 5,
}

// Algorithme de hachage : sert de PRF (et d'intégrité HMAC quand le chiffrement n'est pas AEAD)
public enum IntegrityAlgorithm
{
    Sha1 = 1,
    Sha256 = 2,
    Sha384 = 3,
    Sha512 = 4,
}

// Numéros IANA des groupes Diffie-Hellman IKEv2
public enum DhGroup
{
    Modp2048 = 14,
    Modp3072 = 15,
    Modp4096 = 16,
    Modp6144 = 17,
    Modp8192 = 18,
    Ecp256 = 19,
    Ecp384 = 20,
    Ecp521 = 21,
    Curve25519 = 31,
    Curve448 = 32,
}

// Phase 1 (IKE SA) : chiffrement, hachage (PRF + intégrité) et groupe DH
public sealed record IkeSuite(EncryptionAlgorithm Encryption, IntegrityAlgorithm Hash, DhGroup Group)
{
    public static readonly IkeSuite Default = new(EncryptionAlgorithm.Aes256Cbc, IntegrityAlgorithm.Sha256, DhGroup.Ecp384);

    public override string ToString() =>
        CryptoAlgorithms.IsAead(Encryption)
            ? $"{CryptoAlgorithms.Name(Encryption)} / PRF {CryptoAlgorithms.Name(Hash)} / {CryptoAlgorithms.Name(Group)}"
            : $"{CryptoAlgorithms.Name(Encryption)} / {CryptoAlgorithms.Name(Hash)} / {CryptoAlgorithms.Name(Group)}";
}

// Phase 2 (Child SA ESP) : chiffrement et intégrité (ignorée en AES-GCM, qui authentifie lui-même)
public sealed record EspSuite(EncryptionAlgorithm Encryption, IntegrityAlgorithm Integrity)
{
    public static readonly EspSuite Default = new(EncryptionAlgorithm.Aes256Cbc, IntegrityAlgorithm.Sha256);

    public override string ToString() =>
        CryptoAlgorithms.IsAead(Encryption)
            ? CryptoAlgorithms.Name(Encryption)
            : $"{CryptoAlgorithms.Name(Encryption)} / {CryptoAlgorithms.Name(Integrity)}";
}

// Identifiants IANA, tailles de clés et primitives de chaque algorithme (RFC 7296, 4106, 5282, 4868)
public static class CryptoAlgorithms
{
    public const ushort EncrAesCbc = 12;
    public const ushort EncrAesGcm16 = 20;   // ICV de 16 octets

    // Listes proposées dans l'interface, dans l'ordre d'affichage
    public static readonly IReadOnlyList<EncryptionAlgorithm> Encryptions = new[]
    {
        EncryptionAlgorithm.Aes256Cbc, EncryptionAlgorithm.Aes192Cbc, EncryptionAlgorithm.Aes128Cbc,
        EncryptionAlgorithm.Aes256Gcm, EncryptionAlgorithm.Aes128Gcm,
    };
    public static readonly IReadOnlyList<IntegrityAlgorithm> Hashes = new[]
    {
        IntegrityAlgorithm.Sha256, IntegrityAlgorithm.Sha384, IntegrityAlgorithm.Sha512, IntegrityAlgorithm.Sha1,
    };
    public static readonly IReadOnlyList<DhGroup> Groups = new[]
    {
        DhGroup.Ecp384, DhGroup.Ecp256, DhGroup.Ecp521, DhGroup.Curve25519, DhGroup.Curve448,
        DhGroup.Modp2048, DhGroup.Modp3072, DhGroup.Modp4096, DhGroup.Modp6144, DhGroup.Modp8192,
    };

    public static string Name(EncryptionAlgorithm e) => e switch
    {
        EncryptionAlgorithm.Aes128Cbc => "AES-128-CBC",
        EncryptionAlgorithm.Aes192Cbc => "AES-192-CBC",
        EncryptionAlgorithm.Aes256Cbc => "AES-256-CBC",
        EncryptionAlgorithm.Aes128Gcm => "AES-128-GCM",
        EncryptionAlgorithm.Aes256Gcm => "AES-256-GCM",
        _ => e.ToString(),
    };

    public static string Name(IntegrityAlgorithm h) => h switch
    {
        IntegrityAlgorithm.Sha1 => "SHA-1",
        IntegrityAlgorithm.Sha256 => "SHA-256",
        IntegrityAlgorithm.Sha384 => "SHA-384",
        IntegrityAlgorithm.Sha512 => "SHA-512",
        _ => h.ToString(),
    };

    public static string Name(DhGroup g) => g switch
    {
        DhGroup.Modp2048 => "DH 14 (MODP-2048)",
        DhGroup.Modp3072 => "DH 15 (MODP-3072)",
        DhGroup.Modp4096 => "DH 16 (MODP-4096)",
        DhGroup.Modp6144 => "DH 17 (MODP-6144)",
        DhGroup.Modp8192 => "DH 18 (MODP-8192)",
        DhGroup.Ecp256 => "DH 19 (ECP-256)",
        DhGroup.Ecp384 => "DH 20 (ECP-384)",
        DhGroup.Ecp521 => "DH 21 (ECP-521)",
        DhGroup.Curve25519 => "DH 31 (Curve25519)",
        DhGroup.Curve448 => "DH 32 (Curve448)",
        _ => $"DH {(int)g}",
    };

    // Algorithmes faibles, gardés pour les vieux FortiGate : signalés dans l'interface
    public static bool IsWeak(IntegrityAlgorithm h) => h == IntegrityAlgorithm.Sha1;
    public static bool IsWeak(DhGroup g) => g == DhGroup.Modp2048;

    public static bool IsAead(EncryptionAlgorithm e) =>
        e is EncryptionAlgorithm.Aes128Gcm or EncryptionAlgorithm.Aes256Gcm;

    public static ushort EncrId(EncryptionAlgorithm e) => IsAead(e) ? EncrAesGcm16 : EncrAesCbc;

    public static int KeyBits(EncryptionAlgorithm e) => e switch
    {
        EncryptionAlgorithm.Aes128Cbc or EncryptionAlgorithm.Aes128Gcm => 128,
        EncryptionAlgorithm.Aes192Cbc => 192,
        EncryptionAlgorithm.Aes256Cbc or EncryptionAlgorithm.Aes256Gcm => 256,
        _ => throw new ArgumentOutOfRangeException(nameof(e)),
    };

    // Matière de clé de chiffrement : clé AES, plus 4 octets de sel en GCM (RFC 4106 §8.1, RFC 5282 §7.1)
    public static int EncrKeyMaterialLength(EncryptionAlgorithm e) => KeyBits(e) / 8 + (IsAead(e) ? GcmSaltLength : 0);

    public const int GcmSaltLength = 4;
    public const int GcmIvLength = 8;
    public const int GcmTagLength = 16;
    public const int CbcIvLength = 16;
    public const int AesBlock = 16;

    public static ushort PrfId(IntegrityAlgorithm h) => h switch
    {
        IntegrityAlgorithm.Sha1 => 2,     // PRF_HMAC_SHA1
        IntegrityAlgorithm.Sha256 => 5,   // PRF_HMAC_SHA2_256
        IntegrityAlgorithm.Sha384 => 6,   // PRF_HMAC_SHA2_384
        IntegrityAlgorithm.Sha512 => 7,   // PRF_HMAC_SHA2_512
        _ => throw new ArgumentOutOfRangeException(nameof(h)),
    };

    public static ushort IntegId(IntegrityAlgorithm h) => h switch
    {
        IntegrityAlgorithm.Sha1 => 2,     // AUTH_HMAC_SHA1_96
        IntegrityAlgorithm.Sha256 => 12,  // AUTH_HMAC_SHA2_256_128
        IntegrityAlgorithm.Sha384 => 13,  // AUTH_HMAC_SHA2_384_192
        IntegrityAlgorithm.Sha512 => 14,  // AUTH_HMAC_SHA2_512_256
        _ => throw new ArgumentOutOfRangeException(nameof(h)),
    };

    // Taille de sortie du HMAC = taille de clé préférée de la PRF et clé d'intégrité (RFC 4868)
    public static int HashLength(IntegrityAlgorithm h) => h switch
    {
        IntegrityAlgorithm.Sha1 => 20,
        IntegrityAlgorithm.Sha256 => 32,
        IntegrityAlgorithm.Sha384 => 48,
        IntegrityAlgorithm.Sha512 => 64,
        _ => throw new ArgumentOutOfRangeException(nameof(h)),
    };

    // ICV tronqué : moitié de la sortie (96 bits pour SHA-1)
    public static int IcvLength(IntegrityAlgorithm h) => h == IntegrityAlgorithm.Sha1 ? 12 : HashLength(h) / 2;

    public static byte[] Hmac(IntegrityAlgorithm h, byte[] key, ReadOnlySpan<byte> data) => h switch
    {
        IntegrityAlgorithm.Sha1 => HMACSHA1.HashData(key, data),
        IntegrityAlgorithm.Sha256 => HMACSHA256.HashData(key, data),
        IntegrityAlgorithm.Sha384 => HMACSHA384.HashData(key, data),
        IntegrityAlgorithm.Sha512 => HMACSHA512.HashData(key, data),
        _ => throw new ArgumentOutOfRangeException(nameof(h)),
    };

    // ICV = HMAC tronqué
    public static byte[] Icv(IntegrityAlgorithm h, byte[] key, ReadOnlySpan<byte> data) =>
        Hmac(h, key, data)[..IcvLength(h)];

    // Taille de la valeur publique KE (RFC 7296 / 5903 / 8031) : module MODP, X||Y en ECP, u en Curve25519/448
    public static int KePublicLength(DhGroup g) => g switch
    {
        DhGroup.Modp2048 => 256,
        DhGroup.Modp3072 => 384,
        DhGroup.Modp4096 => 512,
        DhGroup.Modp6144 => 768,
        DhGroup.Modp8192 => 1024,
        DhGroup.Ecp256 => 64,
        DhGroup.Ecp384 => 96,
        DhGroup.Ecp521 => 132,
        DhGroup.Curve25519 => 32,
        DhGroup.Curve448 => 56,
        _ => throw new ArgumentOutOfRangeException(nameof(g)),
    };

    public static byte[] AesCbc(byte[] key, byte[] iv, byte[] data, bool encrypt)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        return encrypt
            ? aes.EncryptCbc(data, iv, PaddingMode.None)
            : aes.DecryptCbc(data, iv, PaddingMode.None);
    }

    // AES-GCM : keyMaterial = clé AES | sel (4 octets), nonce = sel | IV (8 octets)
    public static void GcmSeal(byte[] keyMaterial, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> plain,
                               Span<byte> cipher, Span<byte> tag, ReadOnlySpan<byte> aad)
    {
        Span<byte> nonce = stackalloc byte[GcmSaltLength + GcmIvLength];
        keyMaterial.AsSpan(keyMaterial.Length - GcmSaltLength).CopyTo(nonce);
        iv.CopyTo(nonce[GcmSaltLength..]);
        using var gcm = new AesGcm(keyMaterial.AsSpan(0, keyMaterial.Length - GcmSaltLength), GcmTagLength);
        gcm.Encrypt(nonce, plain, cipher, tag, aad);
    }

    // Lève AuthenticationTagMismatchException (CryptographicException) si le tag est faux
    public static void GcmOpen(byte[] keyMaterial, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> cipher,
                               ReadOnlySpan<byte> tag, Span<byte> plain, ReadOnlySpan<byte> aad)
    {
        Span<byte> nonce = stackalloc byte[GcmSaltLength + GcmIvLength];
        keyMaterial.AsSpan(keyMaterial.Length - GcmSaltLength).CopyTo(nonce);
        iv.CopyTo(nonce[GcmSaltLength..]);
        using var gcm = new AesGcm(keyMaterial.AsSpan(0, keyMaterial.Length - GcmSaltLength), GcmTagLength);
        gcm.Decrypt(nonce, cipher, tag, plain, aad);
    }
}
