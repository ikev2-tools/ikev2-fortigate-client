using System.Buffers.Binary;
using System.IO;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Ike;

public sealed record IkePayload(byte Type, bool Critical, byte[] Body);

public sealed record IkeTransform(byte Type, ushort Id, int? KeyBits);

public sealed record IkeSaInitResult(
    byte[] ResponderNonce,
    ushort DhGroup,
    byte[] ResponderKePublic,
    IReadOnlyList<IkeTransform> Transforms);

public static class IkeParser
{
    // Lit la chaîne de payloads d'un message IKE (en-tête de 28 octets déjà exclu)
public static List<IkePayload> ParsePayloads(byte[] message)
{
    if (message.Length < IkeHeader.Size)
        throw new InvalidDataException(
            Loc.T($"Message IKE trop court : {message.Length} octets. Hex : {Convert.ToHexString(message)}",
                  $"IKE message too short: {message.Length} bytes. Hex: {Convert.ToHexString(message)}"));

    var payloads = new List<IkePayload>();
    byte next = message[16];
    int offset = IkeHeader.Size;

    while (next != PayloadType.None)
    {
        if (offset + 4 > message.Length)
            throw new InvalidDataException(
                Loc.T($"En-tête de payload tronqué : type {next} à l'offset {offset}, taille totale {message.Length} octets.",
                      $"Truncated payload header: type {next} at offset {offset}, total size {message.Length} bytes."));

        byte nextNext = message[offset];
        bool critical = (message[offset + 1] & 0x80) != 0;
        int length = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(offset + 2));

        if (length < 4 || offset + length > message.Length)
            throw new InvalidDataException(
                Loc.T($"Longueur de payload invalide : {length} (type {next}, offset {offset}, taille totale {message.Length}).",
                      $"Invalid payload length: {length} (type {next}, offset {offset}, total size {message.Length})."));

        byte[] body = message[(offset + 4)..(offset + length)];
        payloads.Add(new IkePayload(next, critical, body));

        // Le payload SK contient tous les payloads suivants, chiffrés : rien ne suit en clair
        if (next == PayloadType.SK)
            break;

        next = nextNext;
        offset += length;
    }

    return payloads;
}

    // Décode la réponse IKE_SA_INIT et vérifie qu'elle correspond à notre proposition
    public static IkeSaInitResult ParseSaInitResponse(byte[] message, IkeSuite? suite = null)
    {
        suite ??= IkeSuite.Default;
        var payloads = ParsePayloads(message);

        // Une erreur du FortiGate arrive sous forme de payload Notify
        foreach (var p in payloads.Where(p => p.Type == PayloadType.Notify))
            ThrowIfErrorNotify(p.Body);

        var sa = Find(payloads, PayloadType.SA);
        var ke = Find(payloads, PayloadType.KE);
        var nonce = Find(payloads, PayloadType.Nonce);
        if (nonce.Body.Length < 16 || nonce.Body.Length > 256)   // RFC 7296, section 3.9
            throw new InvalidDataException(Loc.T($"Nonce du FortiGate de taille invalide ({nonce.Body.Length} octets).",
                                                 $"FortiGate nonce has an invalid size ({nonce.Body.Length} bytes)."));

        var transforms = ParseFirstProposal(sa.Body);
        CheckAgainstOurProposal(transforms, suite);

        if (ke.Body.Length < 4)
            throw new InvalidDataException(Loc.T("Payload KE trop court.", "KE payload too short."));
        ushort group = U16(ke.Body, 0);
        byte[] kePublic = ke.Body[4..];
        if (group != (ushort)suite.Group || kePublic.Length != CryptoAlgorithms.KePublicLength(suite.Group))
            throw new InvalidDataException(Loc.T($"Clé DH inattendue : groupe {group}, {kePublic.Length} octets.",
                                                 $"Unexpected DH key: group {group}, {kePublic.Length} bytes."));

        return new IkeSaInitResult(nonce.Body, group, kePublic, transforms);
    }

    private static IkePayload Find(List<IkePayload> payloads, byte type) =>
        payloads.FirstOrDefault(p => p.Type == type)
        ?? throw new InvalidDataException(Loc.T($"Payload {type} absent de la réponse.", $"Payload {type} missing from the response."));

    // Payload SA : proposition (last, reserved, length, number, protocol, spiSize, count)
    internal static List<IkeTransform> ParseFirstProposal(byte[] body)
    {
        static InvalidDataException Truncated() =>
            new(Loc.T("Proposition SA tronquée ou mal formée.", "Truncated or malformed SA proposal."));

        if (body.Length < 8)
            throw Truncated();
        byte spiSize = body[6];
        int count = body[7];
        int t = 8 + spiSize;

        var list = new List<IkeTransform>();
        for (int i = 0; i < count; i++)
        {
            if (t + 8 > body.Length)
                throw Truncated();
            int tLen = U16(body, t + 2);
            if (tLen < 8 || t + tLen > body.Length)
                throw Truncated();
            byte type = body[t + 4];
            ushort id = U16(body, t + 6);

            int? keyBits = null;
            int a = t + 8;
            while (a < t + tLen)
            {
                if (a + 4 > t + tLen)
                    throw Truncated();
                ushort attr = U16(body, a);
                bool tv = (attr & 0x8000) != 0;
                ushort attrType = (ushort)(attr & 0x7FFF);

                if (tv)
                {
                    if (attrType == 14)            // Key Length
                        keyBits = U16(body, a + 2);
                    a += 4;
                }
                else
                {
                    int attrLen = U16(body, a + 2);
                    if (a + 4 + attrLen > t + tLen)
                        throw Truncated();
                    a += 4 + attrLen;
                }
            }

            list.Add(new IkeTransform(type, id, keyBits));
            t += tLen;
        }

        return list;
    }

    // Le FortiGate doit avoir retenu exactement ce que nous avons proposé (un seul transform par type,
    // aucun type inattendu) : sinon les clés seraient fausses ou plus faibles que prévu
    internal static void CheckAgainstOurProposal(IReadOnlyList<IkeTransform> transforms, IkeSuite suite)
    {
        bool aead = CryptoAlgorithms.IsAead(suite.Encryption);
        bool encr = false, prf = false, integ = aead, dh = false;
        foreach (var t in transforms)
        {
            bool ok = t.Type switch
            {
                1 => !encr && t.Id == CryptoAlgorithms.EncrId(suite.Encryption) && t.KeyBits == CryptoAlgorithms.KeyBits(suite.Encryption) && (encr = true),
                2 => !prf && t.Id == CryptoAlgorithms.PrfId(suite.Hash) && (prf = true),
                3 => aead ? t.Id == 0 : !integ && t.Id == CryptoAlgorithms.IntegId(suite.Hash) && (integ = true),
                4 => !dh && t.Id == (ushort)suite.Group && (dh = true),
                _ => false,
            };
            if (!ok) { encr = false; break; }
        }

        if (!(encr && prf && integ && dh))
            throw new InvalidDataException(
                Loc.T($"Le FortiGate a choisi une autre proposition ({suite} attendus).",
                      $"The FortiGate chose another proposal ({suite} expected)."));
    }

    // Payload Notify : protocol, spiSize, notifyType (2), SPI, data
    private static void ThrowIfErrorNotify(byte[] body)
    {
        if (body.Length < 4)
            throw new InvalidDataException(Loc.T("Payload Notify trop court.", "Notify payload too short."));
        ushort type = U16(body, 2);
        if (type >= 16384) return;   // Notify de statut, pas une erreur

        throw new IkeNotifyException(type);
    }

    private static ushort U16(byte[] b, int offset) =>
        BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(offset));
}