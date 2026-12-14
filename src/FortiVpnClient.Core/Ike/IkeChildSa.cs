using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Ike;

// Clés de la Child SA ESP (RFC 7296, section 2.17). Sans PFS : KEYMAT = prf+(SK_d, Ni | Nr)
public sealed record ChildSaKeys(
    byte[] EncrInitToResp,   // AES-256 : initiateur -> répondeur (sortant pour nous)
    byte[] IntegInitToResp,  // HMAC-SHA256 : initiateur -> répondeur
    byte[] EncrRespToInit,   // AES-256 : répondeur -> initiateur (entrant pour nous)
    byte[] IntegRespToInit,  // HMAC-SHA256 : répondeur -> initiateur
    uint ResponderSpi,       // SPI choisi par le FortiGate (utilisé dans nos paquets sortants)
    uint InitiatorSpi);      // SPI que nous avons proposé (attendu dans les paquets entrants)

public static class IkeChildSa
{
    public static ChildSaKeys Derive(
        IkeKeyMaterial keys, byte[] nonceI, byte[] nonceR, byte[] responderSaBody, uint initiatorSpi)
    {
        if (responderSaBody.Length < 12)
            throw new InvalidDataException(Loc.T("SA de la Child SA trop courte.", "Child SA proposal too short."));
        if (responderSaBody[5] != 3 || responderSaBody[6] != 4)
            throw new InvalidDataException(Loc.T("La Child SA n'est pas une SA ESP avec SPI de 4 octets.",
                                                 "The Child SA is not an ESP SA with a 4-byte SPI."));

        uint spi = BinaryPrimitives.ReadUInt32BigEndian(responderSaBody.AsSpan(8));
        CheckChosenTransforms(responderSaBody);

        byte[] keymat = IkeKeyDerivation.PrfPlus(keys.SkD, Concat(nonceI, nonceR), 128);
        try
        {
            return new ChildSaKeys(
                keymat[0..32], keymat[32..64], keymat[64..96], keymat[96..128],
                spi, initiatorSpi);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keymat);   // les clés ci-dessus sont des copies
        }
    }

    // Le FortiGate doit avoir retenu exactement ce qu'on a proposé : AES-CBC 256, HMAC-SHA2-256-128,
    // pas d'ESN, et aucun groupe DH (les clés sont dérivées sans PFS). Sinon, les clés seraient fausses
    // ou plus faibles que prévu : on refuse.
    internal static void CheckChosenTransforms(byte[] sa)
    {
        int count = sa[7];
        int t = 8 + sa[6];
        bool encr = false, integ = false;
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

            switch (type)
            {
                case 1 when id == 12 && keyBits == 256: encr = true; break;   // ENCR_AES_CBC 256
                case 3 when id == 12: integ = true; break;                    // AUTH_HMAC_SHA2_256_128
                case 5 when id == 0: break;                                   // pas d'ESN
                default:
                    throw new InvalidDataException(
                        Loc.T($"Le FortiGate a choisi pour le tunnel un algorithme non proposé (type {type}, id {id}).",
                              $"The FortiGate chose an algorithm that was not proposed for the tunnel (type {type}, id {id})."));
            }
            t += len;
        }
        if (!encr || !integ)
            throw new InvalidDataException(Loc.T("Le FortiGate n'a pas retenu AES-256-CBC et HMAC-SHA2-256 pour le tunnel.",
                                                 "The FortiGate did not select AES-256-CBC and HMAC-SHA2-256 for the tunnel."));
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