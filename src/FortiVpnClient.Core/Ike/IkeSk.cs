using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Ike;

// Payload SK (Encrypted, RFC 7296 §3.14) selon la suite de la IKE SA :
// - AES-CBC + HMAC : IV (16) | chiffré (padding au bloc) | ICV tronqué sur tout le message
// - AES-GCM (RFC 5282) : IV (8) | chiffré | tag (16), données associées = en-tête IKE + en-tête du payload SK
internal static class IkeSk
{
    private static int AadLength => IkeHeader.Size + 4;

    public static byte[] Build(
        ulong spiI, ulong spiR, IkeKeyMaterial keys, byte exchange, byte flags,
        uint msgId, byte firstType, byte[] inner)
    {
        var suite = keys.Suite;
        if (CryptoAlgorithms.IsAead(suite.Encryption))
        {
            // Pas d'alignement en GCM : seul l'octet « Pad Length » (0) est ajouté
            byte[] plain = new byte[inner.Length + 1];
            inner.CopyTo(plain, 0);
            int ivLen = CryptoAlgorithms.GcmIvLength, tagLen = CryptoAlgorithms.GcmTagLength;
            byte[] message = IkeHeader.Build(spiI, spiR, PayloadType.SK, exchange, flags, msgId,
                Wrap(firstType, new byte[ivLen + plain.Length + tagLen]));

            var m = message.AsSpan();
            int ivOff = AadLength;
            RandomNumberGenerator.Fill(m.Slice(ivOff, ivLen));
            CryptoAlgorithms.GcmSeal(keys.SkEi, m.Slice(ivOff, ivLen), plain,
                m.Slice(ivOff + ivLen, plain.Length), m.Slice(ivOff + ivLen + plain.Length, tagLen), m[..AadLength]);
            CryptographicOperations.ZeroMemory(plain);
            return message;
        }
        else
        {
            int icvLen = CryptoAlgorithms.IcvLength(suite.Hash);
            byte[] iv = RandomNumberGenerator.GetBytes(CryptoAlgorithms.CbcIvLength);
            byte[] padded = PadCbc(inner);
            byte[] cipher = CryptoAlgorithms.AesCbc(keys.SkEi, iv, padded, encrypt: true);
            CryptographicOperations.ZeroMemory(padded);

            var body = new byte[iv.Length + cipher.Length + icvLen];
            iv.CopyTo(body, 0);
            cipher.CopyTo(body, iv.Length);
            byte[] message = IkeHeader.Build(spiI, spiR, PayloadType.SK, exchange, flags, msgId, Wrap(firstType, body));

            int icvOffset = message.Length - icvLen;
            CryptoAlgorithms.Icv(suite.Hash, keys.SkAi, message.AsSpan(0, icvOffset)).CopyTo(message, icvOffset);
            return message;
        }
    }

    // Vérifie le format et l'authenticité (ICV ou tag GCM, clés du répondeur) puis déchiffre.
    // Renvoie le clair avec son padding. InvalidDataException (format) ou CryptographicException (authenticité).
    public static byte[] Open(byte[] raw, IkeKeyMaterial keys)
    {
        var top = IkeParser.ParsePayloads(raw);
        if (top.Count == 0 || top[0].Type != PayloadType.SK)
            throw new InvalidDataException(Loc.T("Réponse IKE_AUTH sans payload SK.", "IKE_AUTH response without SK payload."));

        byte[] sk = top[0].Body;
        var suite = keys.Suite;
        InvalidDataException BadSize() =>
            new(Loc.T($"Payload SK de taille invalide ({sk.Length} octets).", $"SK payload has an invalid size ({sk.Length} bytes)."));
        if (AadLength + sk.Length != raw.Length)
            throw BadSize();

        if (CryptoAlgorithms.IsAead(suite.Encryption))
        {
            int ivLen = CryptoAlgorithms.GcmIvLength, tagLen = CryptoAlgorithms.GcmTagLength;
            if (sk.Length < ivLen + 1 + tagLen)
                throw BadSize();
            var plain = new byte[sk.Length - ivLen - tagLen];
            try
            {
                CryptoAlgorithms.GcmOpen(keys.SkEr, sk.AsSpan(0, ivLen), sk.AsSpan(ivLen, plain.Length),
                    sk.AsSpan(sk.Length - tagLen), plain, raw.AsSpan(0, AadLength));
            }
            catch (CryptographicException)
            {
                throw new CryptographicException(Loc.T("ICV de la réponse invalide.", "Invalid response ICV."));
            }
            return plain;
        }
        else
        {
            int icvLen = CryptoAlgorithms.IcvLength(suite.Hash);
            int ivLen = CryptoAlgorithms.CbcIvLength, block = CryptoAlgorithms.AesBlock;
            if (sk.Length < ivLen + block + icvLen || (sk.Length - ivLen - icvLen) % block != 0)
                throw BadSize();

            int icvOffset = raw.Length - icvLen;
            byte[] expected = CryptoAlgorithms.Icv(suite.Hash, keys.SkAr, raw.AsSpan(0, icvOffset));
            if (!CryptographicOperations.FixedTimeEquals(expected, raw.AsSpan(icvOffset)))
                throw new CryptographicException(Loc.T("ICV de la réponse invalide.", "Invalid response ICV."));

            return CryptoAlgorithms.AesCbc(keys.SkEr, sk[..ivLen], sk[ivLen..^icvLen], encrypt: false);
        }
    }

    private static byte[] PadCbc(byte[] plain)
    {
        int block = CryptoAlgorithms.AesBlock;
        int padLen = (block - (plain.Length + 1) % block) % block;
        var padded = new byte[plain.Length + padLen + 1];
        plain.CopyTo(padded, 0);
        for (int i = 0; i < padLen; i++)
            padded[plain.Length + i] = (byte)(i + 1);
        padded[^1] = (byte)padLen;
        return padded;
    }

    private static byte[] Wrap(byte next, byte[] body)
    {
        var r = new byte[4 + body.Length];
        r[0] = next;
        BinaryPrimitives.WriteUInt16BigEndian(r.AsSpan(2), (ushort)r.Length);
        body.CopyTo(r, 4);
        return r;
    }
}
