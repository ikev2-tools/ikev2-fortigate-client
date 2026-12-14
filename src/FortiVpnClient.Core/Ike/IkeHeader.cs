using System.Buffers.Binary;

namespace FortiVpnClient.Core.Ike;

public static class IkeConstants
{
    public const byte VersionIkev2 = 0x20;   // version majeure 2, mineure 0
    public const byte ExchangeIkeSaInit = 34;
    public const byte ExchangeIkeAuth = 35;
    public const byte ExchangeInformational = 37;
    public const byte FlagInitiator = 0x08;
    public const byte FlagResponse = 0x20;
}

public static class IkeHeader
{
    public const int Size = 28;

    // Construit un message IKE complet : en-tête de 28 octets + payloads déjà sérialisés
    public static byte[] Build(
        ulong initiatorSpi, ulong responderSpi,
        byte firstPayload, byte exchangeType, byte flags,
        uint messageId, byte[] payloads)
    {
        var packet = new byte[Size + payloads.Length];

        BinaryPrimitives.WriteUInt64BigEndian(packet.AsSpan(0), initiatorSpi);
        BinaryPrimitives.WriteUInt64BigEndian(packet.AsSpan(8), responderSpi);
        packet[16] = firstPayload;
        packet[17] = IkeConstants.VersionIkev2;
        packet[18] = exchangeType;
        packet[19] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(20), messageId);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(24), (uint)packet.Length);

        payloads.CopyTo(packet, Size);
        return packet;
    }
}