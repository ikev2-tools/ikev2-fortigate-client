using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Ike;

// Clés de la Child SA ESP (RFC 7296, section 2.17). Sans PFS : KEYMAT = prf+(SK_d, Ni | Nr).
// Clé de chiffrement : clé AES (+ 4 octets de sel en GCM). Clé d'intégrité : vide en GCM.
public sealed record ChildSaKeys(
    byte[] EncrInitToResp,   // initiateur -> répondeur (sortant pour nous)
    byte[] IntegInitToResp,
    byte[] EncrRespToInit,   // répondeur -> initiateur (entrant pour nous)
    byte[] IntegRespToInit,
    uint ResponderSpi,       // SPI choisi par le FortiGate (utilisé dans nos paquets sortants)
    uint InitiatorSpi)       // SPI que nous avons proposé (attendu dans les paquets entrants)
{
    public EspSuite Suite { get; init; } = EspSuite.Default;
}

public static class IkeChildSa
{
    public static ChildSaKeys Derive(
        IkeKeyMaterial keys, byte[] nonceI, byte[] nonceR, byte[] responderSaBody, uint initiatorSpi,
        EspSuite? suite = null)
    {
        suite ??= EspSuite.Default;
        if (responderSaBody.Length < 12)
            throw new InvalidDataException(Loc.T("SA de la Child SA trop courte.", "Child SA proposal too short."));
        if (responderSaBody[5] != 3 || responderSaBody[6] != 4)
            throw new InvalidDataException(Loc.T("La Child SA n'est pas une SA ESP avec SPI de 4 octets.",
                                                 "The Child SA is not an ESP SA with a 4-byte SPI."));

        uint spi = BinaryPrimitives.ReadUInt32BigEndian(responderSaBody.AsSpan(8));
        CheckChosenTransforms(responderSaBody, suite);

        int enc = CryptoAlgorithms.EncrKeyMaterialLength(suite.Encryption);
        int integ = CryptoAlgorithms.IsAead(suite.Encryption) ? 0 : CryptoAlgorithms.HashLength(suite.Integrity);
        byte[] keymat = IkeKeyDerivation.PrfPlus(keys.Suite.Hash, keys.SkD, Concat(nonceI, nonceR), 2 * (enc + integ));
        try
        {
            int o = 0;
            byte[] Take(int n) { var r = keymat[o..(o + n)]; o += n; return r; }
            return new ChildSaKeys(Take(enc), Take(integ), Take(enc), Take(integ), spi, initiatorSpi) { Suite = suite };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keymat);   // les clés ci-dessus sont des copies
        }
    }

    // Le FortiGate doit avoir retenu exactement ce qu'on a proposé : chiffrement et intégrité choisis,
    // pas d'ESN, et aucun groupe DH (les clés sont dérivées sans PFS). Sinon, les clés seraient fausses
    // ou plus faibles que prévu : on refuse.
    internal static void CheckChosenTransforms(byte[] sa, EspSuite? suite = null)
    {
        suite ??= EspSuite.Default;
        bool aead = CryptoAlgorithms.IsAead(suite.Encryption);
        int count = sa[7];
        int t = 8 + sa[6];
        bool encr = false, integ = aead;
        for (int i = 0; i < count; i++)
        {
            if (t + 8 > sa.Length)
                throw new InvalidDataException(Loc.T("Transform de la Child SA tronqué.", "Truncated Child SA transform."));
            int len = BinaryPrimitives.ReadUInt16BigEndian(sa.AsSpan(t + 2));
            if (len < 8 || t + len > sa.Length)
                throw new InvalidDataException(Loc.T("Longueur de transform invalide dans la Child SA.", "Invalid transform length in the Child SA."));
            byte type = sa[t + 4];
            ushort id = BinaryPrimitives.ReadUInt16BigEndian(sa.AsSpan(t + 6));
            int? keyBits = len >= 12 && BinaryPrimitives.ReadUInt16BigEndian(sa.AsSpan(t + 8)) == 0x800E
                ? BinaryPrimitives.ReadUInt16BigEndian(sa.AsSpan(t + 10)) : null;

            bool ok = type switch
            {
                1 => !encr && id == CryptoAlgorithms.EncrId(suite.Encryption) && keyBits == CryptoAlgorithms.KeyBits(suite.Encryption) && (encr = true),
                3 => aead ? id == 0 : !integ && id == CryptoAlgorithms.IntegId(suite.Integrity) && (integ = true),
                5 => id == 0,   // pas d'ESN
                _ => false,
            };
            if (!ok)
                throw new InvalidDataException(
                    Loc.T($"Le FortiGate a choisi pour le tunnel un algorithme non proposé (type {type}, id {id}).",
                          $"The FortiGate chose an algorithm that was not proposed for the tunnel (type {type}, id {id})."));
            t += len;
        }
        if (!encr || !integ)
            throw new InvalidDataException(Loc.T($"Le FortiGate n'a pas retenu {suite} pour le tunnel.",
                                                 $"The FortiGate did not select {suite} for the tunnel."));
    }

    public static void Wipe(ChildSaKeys k)
    {
        CryptographicOperations.ZeroMemory(k.EncrInitToResp);
        CryptographicOperations.ZeroMemory(k.IntegInitToResp);
        CryptographicOperations.ZeroMemory(k.EncrRespToInit);
        CryptographicOperations.ZeroMemory(k.IntegRespToInit);
    }

    private static byte[] Concat(byte[] a, byte[] b)
    {
        var r = new byte[a.Length + b.Length];
        a.CopyTo(r, 0);
        b.CopyTo(r, a.Length);
        return r;
    }
}
