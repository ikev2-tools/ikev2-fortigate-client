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
    private const ushort EncrAesCbc = 12;
    private const ushort PrfHmacSha2_256 = 5;
    private const ushort IntegHmacSha2_256_128 = 12;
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

    // Payload SA avec une seule proposition IKE contenant les 4 transforms
    public static byte[] BuildSaInitBody()
    {
        var transforms = Concat(new[]
        {
            Transform(TransformEncr, EncrAesCbc, keyBits: 256, last: false),
            Transform(TransformPrf, PrfHmacSha2_256, keyBits: null, last: false),
            Transform(TransformInteg, IntegHmacSha2_256_128, keyBits: null, last: false),
            Transform(TransformDh, DhGroup20, keyBits: null, last: true),
        });

        // Proposition : last(1) reserved(1) length(2) number(1) protocol(1) spiSize(1) transforms(1)
        var proposal = new byte[8 + transforms.Length];
        proposal[0] = 0;                 // dernière proposition
        BinaryPrimitives.WriteUInt16BigEndian(proposal.AsSpan(2), (ushort)proposal.Length);
        proposal[4] = 1;                 // numéro de proposition
        proposal[5] = ProtocolIke;
        proposal[6] = 0;                 // pas de SPI pour IKE_SA_INIT
        proposal[7] = 4;                 // nombre de transforms
        transforms.CopyTo(proposal, 8);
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
    public static byte[] BuildSaInitRequest(ulong initiatorSpi, byte[] kePublicKey, byte[] nonce)
    {
        byte[] payloads = Chain(
            (PayloadType.SA, BuildSaInitBody()),
            (PayloadType.KE, BuildKeBody(DhGroup20, kePublicKey)),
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