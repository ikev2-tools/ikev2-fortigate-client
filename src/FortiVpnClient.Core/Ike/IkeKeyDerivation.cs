using System.Buffers.Binary;
using System.Security.Cryptography;

namespace FortiVpnClient.Core.Ike;

// Clés IKE dérivées. Tailles selon la suite : SK_d/SK_pi/SK_pr = sortie de la PRF, SK_a = clé HMAC
// (vide en AES-GCM), SK_e = clé AES (+ 4 octets de sel en GCM)
public sealed record IkeKeyMaterial(
    byte[] SkD,
    byte[] SkAi, byte[] SkAr,   // intégrité : initiateur -> répondeur, puis répondeur -> initiateur
    byte[] SkEi, byte[] SkEr,   // chiffrement : initiateur -> répondeur, puis répondeur -> initiateur
    byte[] SkPi, byte[] SkPr)   // AUTH : initiateur, puis répondeur
{
    public IkeSuite Suite { get; init; } = IkeSuite.Default;
}

public static class IkeKeyDerivation
{
    // Dérive toutes les clés de la IKE SA (RFC 7296, section 2.14)
    public static IkeKeyMaterial Derive(
        byte[] sharedSecret, byte[] nonceI, byte[] nonceR, ulong spiI, ulong spiR, IkeSuite? suite = null)
    {
        suite ??= IkeSuite.Default;
        var prf = suite.Hash;
        byte[] nonces = Concat(nonceI, nonceR);

        // SKEYSEED = prf(Ni | Nr, g^ir)
        byte[] skeyseed = CryptoAlgorithms.Hmac(prf, nonces, sharedSecret);

        byte[] spis = new byte[16];
        BinaryPrimitives.WriteUInt64BigEndian(spis.AsSpan(0), spiI);
        BinaryPrimitives.WriteUInt64BigEndian(spis.AsSpan(8), spiR);

        int prfLen = CryptoAlgorithms.HashLength(prf);
        int integLen = CryptoAlgorithms.IsAead(suite.Encryption) ? 0 : CryptoAlgorithms.HashLength(suite.Hash);
        int encLen = CryptoAlgorithms.EncrKeyMaterialLength(suite.Encryption);

        // keymat = prf+(SKEYSEED, Ni | Nr | SPIi | SPIr) = SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi | SK_pr
        byte[] keymat = PrfPlus(prf, skeyseed, Concat(nonces, spis), 3 * prfLen + 2 * integLen + 2 * encLen);
        CryptographicOperations.ZeroMemory(skeyseed);
        try
        {
            int o = 0;
            byte[] Take(int n) { var r = keymat[o..(o + n)]; o += n; return r; }
            return new IkeKeyMaterial(
                SkD: Take(prfLen),
                SkAi: Take(integLen), SkAr: Take(integLen),
                SkEi: Take(encLen), SkEr: Take(encLen),
                SkPi: Take(prfLen), SkPr: Take(prfLen)) { Suite = suite };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keymat);   // les clés ci-dessus sont des copies
        }
    }

    // AUTH par secret partagé (RFC 7296, 2.15) : prf(prf(secret, "Key Pad for IKEv2"), octets signés).
    // La clé intermédiaire prf(secret, pad) est effacée.
    public static byte[] AuthMac(IntegrityAlgorithm prf, byte[] secret, byte[] signedOctets)
    {
        byte[] padded = CryptoAlgorithms.Hmac(prf, secret, KeyPad);
        try
        {
            return CryptoAlgorithms.Hmac(prf, padded, signedOctets);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(padded);
        }
    }

    public static byte[] AuthMac(byte[] secret, byte[] signedOctets) => AuthMac(IntegrityAlgorithm.Sha256, secret, signedOctets);

    private static readonly byte[] KeyPad = System.Text.Encoding.ASCII.GetBytes("Key Pad for IKEv2");

    public static void Wipe(IkeKeyMaterial k)
    {
        CryptographicOperations.ZeroMemory(k.SkD); CryptographicOperations.ZeroMemory(k.SkAi); CryptographicOperations.ZeroMemory(k.SkAr);
        CryptographicOperations.ZeroMemory(k.SkEi); CryptographicOperations.ZeroMemory(k.SkEr); CryptographicOperations.ZeroMemory(k.SkPi); CryptographicOperations.ZeroMemory(k.SkPr);
    }

    // prf+ (RFC 7296) : T1 = prf(K, S | 1), Tn = prf(K, Tn-1 | S | n)
    public static byte[] PrfPlus(IntegrityAlgorithm prf, byte[] key, byte[] seed, int length)
    {
        var output = new byte[length];
        byte[] previous = Array.Empty<byte>();
        int offset = 0;

        // Les blocs T et les concaténations contiennent de la matière de clé : effacés au fur et à mesure
        for (int counter = 1; offset < length; counter++)
        {
            if (counter > 255)
                throw new CryptographicException("prf+ output too long");
            byte[] input = Concat(previous, seed, new[] { (byte)counter });
            byte[] block = CryptoAlgorithms.Hmac(prf, key, input);
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(previous);
            previous = block;
            int n = Math.Min(previous.Length, length - offset);
            Array.Copy(previous, 0, output, offset, n);
            offset += n;
        }
        CryptographicOperations.ZeroMemory(previous);

        return output;
    }

    public static byte[] PrfPlus(byte[] key, byte[] seed, int length) => PrfPlus(IntegrityAlgorithm.Sha256, key, seed, length);

    // SK_pi / SK_pr ne servent qu'aux AUTH de l'authentification (pas de renégociation dans ce client) :
    // effacées dès qu'elle est terminée
    public static void WipeAuthKeys(IkeKeyMaterial k)
    {
        CryptographicOperations.ZeroMemory(k.SkPi);
        CryptographicOperations.ZeroMemory(k.SkPr);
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
