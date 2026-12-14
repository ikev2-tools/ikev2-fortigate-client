using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Ike;

public sealed record IkeAuthResult(
    bool AuthVerified,      // AUTH du FortiGate vérifié avec notre PSK et nos clés
    bool EapRequired,       // le FortiGate demande EAP
    bool ChildSaAccepted,   // le FortiGate a répondu avec un payload SA
    string? AssignedIp,     // IP interne attribuée (Config Mode)
    byte[] RawResponse,     // réponse brute IKE_AUTH (sert à l'étape EAP)
    byte[]? ChildSpi = null,  // SPI proposé dans ce IKE_AUTH : réutilisé au IKE_AUTH final
    byte[]? ResponderId = null); // payload IDr du FortiGate (couvert par son AUTH) : sert à son empreinte
public static class IkeAuth
{
    private const byte IdKeyId = 11;            // ID_KEY_ID
    private const byte AuthSharedKeyMic = 2;    // méthode AUTH : clé partagée
    private const byte TsIpv4AddrRange = 7;     // TS_IPV4_ADDR_RANGE
    private const int IvLength = 16;
    private const int BlockLength = 16;
    private const int IcvLength = 16;           // HMAC-SHA2-256-128

    public static async Task<IkeAuthResult> RunPskAsync(
        IkeChannel channel,
        IkeSaInitResponse saInit,
        IkeSaInitResult parsed,
        byte[] nonceI,
        IkeKeyMaterial keys,
        byte[] psk,
        string identity,
        int timeoutMs = 5000)
    {
        ulong spiI = BinaryPrimitives.ReadUInt64BigEndian(saInit.RequestRaw.AsSpan(0));

        // 1. Corps du payload IDi
        byte[] idBody = new byte[4 + Encoding.ASCII.GetByteCount(identity)];
        idBody[0] = IdKeyId;
        Encoding.ASCII.GetBytes(identity, idBody.AsSpan(4));

        // 2. AUTH = prf(prf(PSK, "Key Pad for IKEv2"), RealMessage1 | Nr | prf(SK_pi, IDi))
        byte[] signedOctets = Concat(
            saInit.RequestRaw,
            parsed.ResponderNonce,
            HMACSHA256.HashData(keys.SkPi, idBody));
        byte[] authData = IkeKeyDerivation.AuthMac(psk, signedOctets);
        byte[] authBody = Concat(new byte[] { AuthSharedKeyMic, 0, 0, 0 }, authData);

        // 3. Payloads internes
        byte[] childSpi = RandomNumberGenerator.GetBytes(4);
        byte[] inner = IkePayloads.Chain(
            (PayloadType.IDi, idBody),
            (PayloadType.CP, ConfigRequestBody()),
            (PayloadType.SA, ChildSaBody(childSpi)),
            (PayloadType.TSi, TrafficSelectorsBody()),
            (PayloadType.TSr, TrafficSelectorsBody()));

        // 4. Chiffrement AES-256-CBC avec SK_ei, puis payload SK
        byte[] iv = RandomNumberGenerator.GetBytes(IvLength);
        byte[] cipher = AesCbc(keys.SkEi, iv, PadIke(inner), encrypt: true);
        byte[] skPayload = Wrap(PayloadType.IDi, Concat(iv, cipher, new byte[IcvLength]));

        byte[] message = IkeHeader.Build(
            spiI, saInit.ResponderSpi,
            PayloadType.SK, IkeConstants.ExchangeIkeAuth, IkeConstants.FlagInitiator,
            messageId: 1, payloads: skPayload);

        // 5. ICV = HMAC-SHA2-256-128(SK_ai, message jusqu'à l'ICV exclu)
        int icvOffset = message.Length - IcvLength;
        byte[] icv = HMACSHA256.HashData(keys.SkAi, message[..icvOffset]).AsSpan(0, IcvLength).ToArray();
        icv.CopyTo(message, icvOffset);

        // 6. Envoi (le canal ajoute son encapsulation), puis réception
        await channel.SendIkeAsync(message);
        byte[] raw = await IkeTransport.ReceiveResponseAsync(channel, timeoutMs, spiI, 1);

        return ParseResponse(raw, saInit, nonceI, keys, psk, childSpi);
    }

    private static IkeAuthResult ParseResponse(
        byte[] raw, IkeSaInitResponse saInit, byte[] nonceI, IkeKeyMaterial keys, byte[] psk, byte[] childSpi)
    {
        var top = IkeParser.ParsePayloads(raw);
        if (top.Count == 0 || top[0].Type != PayloadType.SK)
            throw new InvalidDataException(
                Loc.T($"Réponse IKE_AUTH inattendue (premier payload {(top.Count > 0 ? top[0].Type : 0)}).",
                      $"Unexpected IKE_AUTH response (first payload {(top.Count > 0 ? top[0].Type : 0)})."));

        // ICV de la réponse, vérifié avec SK_ar
        int rIcv = raw.Length - IcvLength;
        byte[] expectedIcv = HMACSHA256.HashData(keys.SkAr, raw[..rIcv]).AsSpan(0, IcvLength).ToArray();
        if (!CryptographicOperations.FixedTimeEquals(expectedIcv, raw[rIcv..]))
            throw new CryptographicException(Loc.T("ICV de la réponse invalide : clés ou messages incohérents.",
                                                   "Invalid response ICV: inconsistent keys or messages."));

        // Déchiffrement avec SK_er
        byte[] sk = top[0].Body;   // IV | chiffré | ICV
        byte[] rIv = sk[..IvLength];
        byte[] rCipher = sk[IvLength..^IcvLength];
        byte[] plain = AesCbc(keys.SkEr, rIv, rCipher, encrypt: false);

        int padLen = plain[^1];
        if (padLen + 1 > plain.Length)
            throw new InvalidDataException(Loc.T("Padding IKE invalide.", "Invalid IKE padding."));
        byte[] innerR = plain[..^(padLen + 1)];

        var inner = ParseInner(raw[IkeHeader.Size], innerR);

        foreach (var n in inner.Where(p => p.Type == PayloadType.Notify))
        {
            ushort code = BinaryPrimitives.ReadUInt16BigEndian(n.Body.AsSpan(2));
            if (code < 16384)
                throw new IkeNotifyException(code);
        }

        bool eapRequired = inner.Any(p => p.Type == PayloadType.EAP);
        bool childAccepted = inner.Any(p => p.Type == PayloadType.SA);

        // AUTH du FortiGate : prf(prf(PSK, pad), RealMessage2 | Ni | prf(SK_pr, IDr))
        bool authVerified = false;
        var authR = inner.FirstOrDefault(p => p.Type == PayloadType.AUTH);
        var idR = inner.FirstOrDefault(p => p.Type == PayloadType.IDr);
        if (authR.Body is not null && idR.Body is not null)
        {
            byte[] signedR = Concat(
                saInit.Raw,
                nonceI,
                HMACSHA256.HashData(keys.SkPr, idR.Body));
            byte[] expectedAuth = IkeKeyDerivation.AuthMac(psk, signedR);
            authVerified = authR.Body.Length == 4 + 32
                && CryptographicOperations.FixedTimeEquals(expectedAuth, authR.Body.AsSpan(4));
        }

        var cp = inner.FirstOrDefault(p => p.Type == PayloadType.CP);
        string? assignedIp = cp.Body is not null ? ParseAssignedIp(cp.Body) : null;

        return new IkeAuthResult(authVerified, eapRequired, childAccepted, assignedIp, raw, childSpi, idR.Body);
    }

    // Payload CP : CFG_REQUEST avec INTERNAL_IP4_ADDRESS et INTERNAL_IP4_DNS
    private static byte[] ConfigRequestBody() => new byte[]
    {
        1, 0, 0, 0,   // CFG_REQUEST, réservé
        0, 1, 0, 0,   // INTERNAL_IP4_ADDRESS, longueur 0
        0, 3, 0, 0    // INTERNAL_IP4_DNS, longueur 0
    };

    private static string? ParseAssignedIp(byte[] cp)
    {
        int off = 4;
        while (off + 4 <= cp.Length)
        {
            ushort type = (ushort)(BinaryPrimitives.ReadUInt16BigEndian(cp.AsSpan(off)) & 0x7FFF);
            int len = BinaryPrimitives.ReadUInt16BigEndian(cp.AsSpan(off + 2));
            if (type == 1 && len == 4 && off + 4 + len <= cp.Length)
                return new IPAddress(cp[(off + 4)..(off + 8)]).ToString();
            off += 4 + len;
        }
        return null;
    }

    // Child SA ESP : AES-256-CBC, HMAC-SHA2-256-128, sans ESN
    private static byte[] ChildSaBody(byte[] spi)
    {
        byte[] transforms = Concat(
            Transform(1, 12, 256, last: false),   // ENCR_AES_CBC 256 bits
            Transform(3, 12, null, last: false),  // AUTH_HMAC_SHA2_256_128
            Transform(5, 0, null, last: true));   // ESN : aucun

        byte[] proposal = new byte[8 + spi.Length + transforms.Length];
        proposal[0] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(proposal.AsSpan(2), (ushort)proposal.Length);
        proposal[4] = 1;      // numéro de proposition
        proposal[5] = 3;      // protocole ESP
        proposal[6] = 4;      // taille du SPI
        proposal[7] = 3;      // nombre de transforms
        spi.CopyTo(proposal, 8);
        transforms.CopyTo(proposal, 8 + spi.Length);
        return proposal;
    }

    // Traffic selectors : 0.0.0.0 à 255.255.255.255, tous protocoles, tous ports
    private static byte[] TrafficSelectorsBody()
    {
        var b = new byte[4 + 16];
        b[0] = 1;                                     // nombre de TS
        b[4] = TsIpv4AddrRange;
        b[5] = 0;                                     // tous protocoles
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(6), 16);
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(8), 0);        // port début
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(10), 0xFFFF);  // port fin
        b.AsSpan(16, 4).Fill(0xFF);                   // adresse fin 255.255.255.255
        return b;
    }

    private static byte[] Transform(byte type, ushort id, int? keyBits, bool last)
    {
        int attrLen = keyBits.HasValue ? 4 : 0;
        var t = new byte[8 + attrLen];
        t[0] = (byte)(last ? 0 : 3);
        BinaryPrimitives.WriteUInt16BigEndian(t.AsSpan(2), (ushort)t.Length);
        t[4] = type;
        BinaryPrimitives.WriteUInt16BigEndian(t.AsSpan(6), id);
        if (keyBits.HasValue)
        {
            BinaryPrimitives.WriteUInt16BigEndian(t.AsSpan(8), 0x800E);
            BinaryPrimitives.WriteUInt16BigEndian(t.AsSpan(10), (ushort)keyBits.Value);
        }
        return t;
    }

    private static byte[] PadIke(byte[] plain)
    {
        int padLen = (BlockLength - (plain.Length + 1) % BlockLength) % BlockLength;
        var padded = new byte[plain.Length + padLen + 1];
        plain.CopyTo(padded, 0);
        for (int i = 0; i < padLen; i++)
            padded[plain.Length + i] = (byte)(i + 1);
        padded[^1] = (byte)padLen;
        return padded;
    }

    private static byte[] AesCbc(byte[] key, byte[] iv, byte[] data, bool encrypt)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.IV = iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        using var transform = encrypt ? aes.CreateEncryptor() : aes.CreateDecryptor();
        return transform.TransformFinalBlock(data, 0, data.Length);
    }

    private static List<(byte Type, byte[] Body)> ParseInner(byte first, byte[] data)
    {
        var list = new List<(byte Type, byte[] Body)>();
        byte next = first;
        int off = 0;
        while (next != PayloadType.None)
        {
            if (off + 4 > data.Length)
                throw new InvalidDataException(Loc.T("Payload interne tronqué.", "Truncated inner payload."));
            byte nextNext = data[off];
            int len = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(off + 2));
            if (len < 4 || off + len > data.Length)
                throw new InvalidDataException(Loc.T($"Longueur de payload interne invalide : {len}.", $"Invalid inner payload length: {len}."));
            list.Add((next, data[(off + 4)..(off + len)]));
            next = nextNext;
            off += len;
        }
        return list;
    }

    private static byte[] Wrap(byte next, byte[] body)
    {
        var r = new byte[4 + body.Length];
        r[0] = next;
        BinaryPrimitives.WriteUInt16BigEndian(r.AsSpan(2), (ushort)r.Length);
        body.CopyTo(r, 4);
        return r;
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