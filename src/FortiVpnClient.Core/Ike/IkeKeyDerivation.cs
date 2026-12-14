using System.Buffers.Binary;
using System.Security.Cryptography;

namespace FortiVpnClient.Core.Ike;

// Clés IKE dérivées (AES-256-CBC, HMAC-SHA256, PRF HMAC-SHA256 : 32 octets chacune)
public sealed record IkeKeyMaterial(
    byte[] SkD,
    byte[] SkAi, byte[] SkAr,   // intégrité : initiateur -> répondeur, puis répondeur -> initiateur
    byte[] SkEi, byte[] SkEr,   // chiffrement : initiateur -> répondeur, puis répondeur -> initiateur
    byte[] SkPi, byte[] SkPr);  // AUTH : initiateur, puis répondeur

public static class IkeKeyDerivation
{
    private const int KeyLength = 32;

    // Dérive toutes les clés de la IKE SA (RFC 7296, section 2.14)
    public static IkeKeyMaterial Derive(
        byte[] sharedSecret, byte[] nonceI, byte[] nonceR, ulong spiI, ulong spiR)
    {
        byte[] nonces = Concat(nonceI, nonceR);

        // SKEYSEED = prf(Ni | Nr, g^ir)
        byte[] skeyseed = HMACSHA256.HashData(nonces, sharedSecret);

        byte[] spis = new byte[16];
        BinaryPrimitives.WriteUInt64BigEndian(spis.AsSpan(0), spiI);
        BinaryPrimitives.WriteUInt64BigEndian(spis.AsSpan(8), spiR);

        // keymat = prf+(SKEYSEED, Ni | Nr | SPIi | SPIr), 7 clés de 32 octets
        byte[] keymat = PrfPlus(skeyseed, Concat(nonces, spis), 7 * KeyLength);
        Array.Clear(skeyseed);
        try
        {
            return Split(keymat);
        }
        finally
        {
            Array.Clear(keymat);   // les clés ci-dessous sont des copies
        }
    }

    // AUTH par secret partagé (RFC 7296, 2.15) : prf(prf(secret, "Key Pad for IKEv2"), octets signés).
    // La clé intermédiaire prf(secret, pad) est effacée.
    public static byte[] AuthMac(byte[] secret, byte[] signedOctets)
    {
        byte[] padded = HMACSHA256.HashData(secret, KeyPad);
        try
        {
            return HMACSHA256.HashData(padded, signedOctets);
        }
        finally
        {
            Array.Clear(padded);
        }
    }

    private static readonly byte[] KeyPad = System.Text.Encoding.ASCII.GetBytes("Key Pad for IKEv2");

    public static void Wipe(IkeKeyMaterial k)
    {
        Array.Clear(k.SkD); Array.Clear(k.SkAi); Array.Clear(k.SkAr);
        Array.Clear(k.SkEi); Array.Clear(k.SkEr); Array.Clear(k.SkPi); Array.Clear(k.SkPr);
    }

    private static IkeKeyMaterial Split(byte[] keymat)
    {
        return new IkeKeyMaterial(
            SkD: keymat[0..32],
            SkAi: keymat[32..64],
            SkAr: keymat[64..96],
            SkEi: keymat[96..128],
            SkEr: keymat[128..160],
            SkPi: keymat[160..192],
            SkPr: keymat[192..224]);
    }

    // prf+ (RFC 7296) : T1 = prf(K, S | 1), Tn = prf(K, Tn-1 | S | n)
    public static byte[] PrfPlus(byte[] key, byte[] seed, int length)
    {
        var output = new byte[length];
        byte[] previous = Array.Empty<byte>();
        int offset = 0;

        for (byte counter = 1; offset < length; counter++)
        {
            previous = HMACSHA256.HashData(key, Concat(previous, seed, new[] { counter }));
            int n = Math.Min(previous.Length, length - offset);
            Array.Copy(previous, 0, output, offset, n);
            offset += n;
        }

        return output;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var result = new byte[parts.Sum(p => p.Length)];
        int offset = 0;
        foreach (var p in parts)
        {
            p.CopyTo(result, offset);
            offset += p.Length;
        }
        return result;
    }
}