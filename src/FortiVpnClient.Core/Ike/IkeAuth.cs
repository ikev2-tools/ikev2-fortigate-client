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

    public static async Task<IkeAuthResult> RunPskAsync(
        IkeChannel channel,
        IkeSaInitResponse saInit,
        IkeSaInitResult parsed,
        byte[] nonceI,
        IkeKeyMaterial keys,
        byte[] psk,
        string identity,
        int timeoutMs = 5000,
        EspSuite? esp = null)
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
            CryptoAlgorithms.Hmac(keys.Suite.Hash, keys.SkPi, idBody));
        byte[] authData = IkeKeyDerivation.AuthMac(keys.Suite.Hash, psk, signedOctets);
        byte[] authBody = Concat(new byte[] { AuthSharedKeyMic, 0, 0, 0 }, authData);

        // 3. Payloads internes
        byte[] childSpi = RandomNumberGenerator.GetBytes(4);
        byte[] inner = IkePayloads.Chain(
            (PayloadType.IDi, idBody),
            (PayloadType.CP, ConfigRequestBody()),
            (PayloadType.SA, IkePayloads.BuildChildSaBody(childSpi, esp)),
            (PayloadType.TSi, TrafficSelectorsBody()),
            (PayloadType.TSr, TrafficSelectorsBody()));

        // 4. Chiffrement et intégrité selon la suite négociée (SK_ei / SK_ai), payload SK
        byte[] message = IkeLogin.BuildSkMessage(spiI, saInit.ResponderSpi, keys,
            IkeConstants.ExchangeIkeAuth, IkeConstants.FlagInitiator, 1, PayloadType.IDi, inner);

        // 6. Envoi (le canal ajoute son encapsulation), puis réception
        await channel.SendIkeAsync(message);
        // Une réponse à l'ICV faux (usurpée) est ignorée : on continue d'attendre la vraie (RFC 7296 §2.21)
        byte[] raw = await IkeTransport.ReceiveResponseAsync(channel, timeoutMs, spiI, 1, r => IkeLogin.IsAuthentic(r, keys));

        return ParseResponse(raw, saInit, nonceI, keys, psk, childSpi);
    }

    private static IkeAuthResult ParseResponse(
        byte[] raw, IkeSaInitResponse saInit, byte[] nonceI, IkeKeyMaterial keys, byte[] psk, byte[] childSpi)
    {
        // Format du payload SK, ICV (SK_ar), puis déchiffrement (SK_er) : même traitement que les échanges EAP
        var inner = IkeLogin.DecryptInner(raw, keys);

        foreach (var n in inner.Where(p => p.Type == PayloadType.Notify))
        {
            if (n.Body.Length < 4)
                throw new InvalidDataException(Loc.T("Payload Notify trop court.", "Notify payload too short."));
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
                CryptoAlgorithms.Hmac(keys.Suite.Hash, keys.SkPr, idR.Body));
            byte[] expectedAuth = IkeKeyDerivation.AuthMac(keys.Suite.Hash, psk, signedR);
            authVerified = authR.Body.Length == 4 + CryptoAlgorithms.HashLength(keys.Suite.Hash)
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