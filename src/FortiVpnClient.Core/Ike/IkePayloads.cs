using System.Buffers.Binary;
using System.Security.Cryptography;

namespace FortiVpnClient.Core.Ike;

public static class PayloadType
{
    public const byte None = 0;
    public const byte SA = 33;
    public const byte KE = 34;
    public const byte IDi = 35;
    public const byte IDr = 36;
    public const byte AUTH = 39;
    public const byte Nonce = 40;
    public const byte Notify = 41;
    public const byte Delete = 42;
    public const byte TSi = 44;
    public const byte TSr = 45;
    public const byte SK = 46;
    public const byte CP = 47;
    public const byte EAP = 48;
}

public static class IkePayloads
{
    // Constantes IKEv2 (RFC 7296 et registres IANA)
    private const byte ProtocolIke = 1;
    private const byte TransformEncr = 1;
    private const byte TransformPrf = 2;
    private const byte TransformInteg = 3;
    private const byte TransformDh = 4;
    private const ushort AttrKeyLength = 0x800E;   // attribut TV (type+valeur sur 4 octets)
    private const byte TransformEsn = 5;
    private const byte ProtocolEsp = 3;
    public const ushort DhGroup20 = 20;            // ECP-384

    // Chaîne les payloads : chaque en-tête indique le type du payload suivant
    public static byte[] Chain(params (byte Type, byte[] Body)[] items)
    {
        var parts = new List<byte[]>();
        for (int i = 0; i < items.Length; i++)
        {
            byte next = i + 1 < items.Length ? items[i + 1].Type : PayloadType.None;
            parts.Add(Wrap(next, items[i].Body));
        }
        return Concat(parts);
    }

    // En-tête générique de payload : next (1), critical/reserved (1), longueur totale (2)
    private static byte[] Wrap(byte nextPayload, byte[] body)
    {
        var result = new byte[4 + body.Length];
        result[0] = nextPayload;
        BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(2), (ushort)result.Length);
        body.CopyTo(result, 4);
        return result;
    }

    // Payload SA avec une seule proposition IKE : chiffrement, PRF, intégrité (sauf AES-GCM) et groupe DH
    public static byte[] BuildSaInitBody(IkeSuite? suite = null)
    {
        suite ??= IkeSuite.Default;
        var list = new List<(byte Type, ushort Id, int? KeyBits)>
        {
            (TransformEncr, CryptoAlgorithms.EncrId(suite.Encryption), CryptoAlgorithms.KeyBits(suite.Encryption)),
            (TransformPrf, CryptoAlgorithms.PrfId(suite.Hash), null),
        };
        if (!CryptoAlgorithms.IsAead(suite.Encryption))
            list.Add((TransformInteg, CryptoAlgorithms.IntegId(suite.Hash), null));
        list.Add((TransformDh, (ushort)suite.Group, null));
        return Proposal(ProtocolIke, Array.Empty<byte>(), list);
    }

    // Payload SA de la Child SA ESP : chiffrement, intégrité (sauf AES-GCM), pas d'ESN, SPI de 4 octets
    public static byte[] BuildChildSaBody(byte[] spi, EspSuite? suite = null)
    {
        suite ??= EspSuite.Default;
        var list = new List<(byte Type, ushort Id, int? KeyBits)>
        {
            (TransformEncr, CryptoAlgorithms.EncrId(suite.Encryption), CryptoAlgorithms.KeyBits(suite.Encryption)),
        };
        if (!CryptoAlgorithms.IsAead(suite.Encryption))
            list.Add((TransformInteg, CryptoAlgorithms.IntegId(suite.Integrity), null));
        list.Add((TransformEsn, 0, null));
        return Proposal(ProtocolEsp, spi, list);
    }

    // Proposition : last(1) reserved(1) length(2) number(1) protocol(1) spiSize(1) transforms(1) SPI transforms
    private static byte[] Proposal(byte protocol, byte[] spi, List<(byte Type, ushort Id, int? KeyBits)> list)
    {
        var transforms = Concat(list.Select((t, i) => Transform(t.Type, t.Id, t.KeyBits, last: i == list.Count - 1)));
        var proposal = new byte[8 + spi.Length + transforms.Length];
        proposal[0] = 0;                 // dernière proposition
        BinaryPrimitives.WriteUInt16BigEndian(proposal.AsSpan(2), (ushort)proposal.Length);
        proposal[4] = 1;                 // numéro de proposition
        proposal[5] = protocol;
        proposal[6] = (byte)spi.Length;
        proposal[7] = (byte)list.Count;
        spi.CopyTo(proposal, 8);
        transforms.CopyTo(proposal, 8 + spi.Length);
        return proposal;
    }

    // Transform : last(1) reserved(1) length(2) type(1) reserved(1) id(2) [attribut]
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
            BinaryPrimitives.WriteUInt16BigEndian(t.AsSpan(8), AttrKeyLength);
            BinaryPrimitives.WriteUInt16BigEndian(t.AsSpan(10), (ushort)keyBits.Value);
        }
        return t;
    }

    // Payload KE : groupe DH (2), réservé (2), donnée publique
    public static byte[] BuildKeBody(ushort group, byte[] publicKey)
    {
        var body = new byte[4 + publicKey.Length];
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(0), group);
        publicKey.CopyTo(body, 4);
        return body;
    }

    // Nonce aléatoire de 32 octets (RFC 7296 : 16 à 256 octets)
    public static byte[] NewNonce() => RandomNumberGenerator.GetBytes(32);

    // Message IKE_SA_INIT complet, prêt à être envoyé en UDP 500
    public static byte[] BuildSaInitRequest(ulong initiatorSpi, byte[] kePublicKey, byte[] nonce, IkeSuite? suite = null)
    {
        byte[] payloads = Chain(
            (PayloadType.SA, BuildSaInitBody(suite)),
            (PayloadType.KE, BuildKeBody((ushort)(suite ?? IkeSuite.Default).Group, kePublicKey)),
            (PayloadType.Nonce, nonce));

        return IkeHeader.Build(
            initiatorSpi, responderSpi: 0,
            firstPayload: PayloadType.SA,
            exchangeType: IkeConstants.ExchangeIkeSaInit,
            flags: IkeConstants.FlagInitiator,
            messageId: 0,
            payloads: payloads);
    }

    private static byte[] Concat(IEnumerable<byte[]> parts)
    {
        var list = parts.ToList();
        var result = new byte[list.Sum(p => p.Length)];
        int offset = 0;
        foreach (var p in list)
        {
            p.CopyTo(result, offset);
            offset += p.Length;
        }
        return result;
    }
}