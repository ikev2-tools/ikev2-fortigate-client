using System;
using System.Buffers.Binary;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Ike;

public sealed record IkeSaInitResponse(
    ulong ResponderSpi,
    byte ExchangeType,
    byte Flags,
    byte[] Raw,         // réponse brute du FortiGate
    byte[] RequestRaw,  // notre requête brute (entre dans le calcul de AUTH)
    IPAddress Address,  // IP du FortiGate
    bool NatDetected);  // true : passer IKE_AUTH sur UDP 4500

public static class IkeTransport
{
    private const ushort NatDetectionSourceIp = 16388;
    private const ushort NatDetectionDestinationIp = 16389;

    public static ulong NewSpi() => BinaryPrimitives.ReadUInt64BigEndian(RandomNumberGenerator.GetBytes(8));

    public static async Task<IPAddress> ResolveAsync(string host) =>
        (await Dns.GetHostAddressesAsync(host)).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
        ?? throw new SocketException((int)SocketError.HostNotFound);

    // Un seul canal sert à toute la session : même port source pour SA_INIT et IKE_AUTH
    public static async Task<IkeSaInitResponse> SendSaInitAsync(
        IkeChannel channel,
        ulong initiatorSpi,
        IkeKeyExchange keyExchange,
        byte[] nonce,
        int timeoutMs = 5000,
        IkeSuite? suite = null)
    {
        suite ??= IkeSuite.Default with { Group = keyExchange.Group };
        if (suite.Group != keyExchange.Group)
            throw new ArgumentException("DH group mismatch between the proposal and the key exchange.");
        IPAddress ip = channel.Peer;
        int peerPort = channel.PeerPort;
        int localPort = channel.LocalEndPoint.Port;
        IPAddress localIp = channel.IsTcp ? channel.LocalEndPoint.Address : GetLocalAddressFor(ip);

        byte[] sourceHash = NatHash(initiatorSpi, 0, localIp, localPort);
        byte[] destHash = NatHash(initiatorSpi, 0, ip, peerPort);

        byte[] payloads = IkePayloads.Chain(
            (PayloadType.SA, IkePayloads.BuildSaInitBody(suite)),
            (PayloadType.KE, IkePayloads.BuildKeBody((ushort)keyExchange.Group, keyExchange.PublicKeyBytes)),
            (PayloadType.Nonce, nonce),
            (PayloadType.Notify, NotifyBody(NatDetectionSourceIp, sourceHash)),
            (PayloadType.Notify, NotifyBody(NatDetectionDestinationIp, destHash)));

        byte[] request = IkeHeader.Build(
            initiatorSpi, 0, PayloadType.SA,
            IkeConstants.ExchangeIkeSaInit, IkeConstants.FlagInitiator, 0, payloads);

        await channel.SendIkeAsync(request);

        // SA_INIT n'est pas authentifié : une réponse mal formée (paquet usurpé ou abîmé) est écartée et l'on
        // continue d'attendre. Un Notify d'erreur reste accepté (il interrompt la connexion : inévitable sans
        // authentification). Si rien de valable n'arrive, la dernière raison de rejet est signalée.
        Exception? rejected = null;
        bool Acceptable(byte[] r)
        {
            try
            {
                IkeParser.ParseSaInitResponse(r, suite);
                return true;
            }
            catch (IkeNotifyException) { return true; }
            catch (InvalidDataException ex) { rejected = ex; return false; }
        }
        byte[] raw;
        try
        {
            raw = await ReceiveResponseAsync(channel, timeoutMs, initiatorSpi, 0, Acceptable);
        }
        catch (TimeoutException) when (rejected is not null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(rejected).Throw();
            throw;
        }

        if (raw.Length < IkeHeader.Size)
            throw new InvalidDataException(Loc.T($"Réponse trop courte : {raw.Length} octets.", $"Response too short: {raw.Length} bytes."));

        ulong responderSpi = BinaryPrimitives.ReadUInt64BigEndian(raw.AsSpan(8));

        // Détection NAT : le FortiGate renvoie le hash de l'adresse qu'il voit pour nous
        bool mismatch = false;
        foreach (var p in IkeParser.ParsePayloads(raw))
        {
            if (p.Type != PayloadType.Notify || p.Body.Length < 4) continue;
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(p.Body.AsSpan(2));
            byte[] data = p.Body[4..];

            if (type == NatDetectionSourceIp &&
                !data.SequenceEqual(NatHash(initiatorSpi, responderSpi, localIp, localPort)))
                mismatch = true;

            if (type == NatDetectionDestinationIp &&
                !data.SequenceEqual(NatHash(initiatorSpi, responderSpi, ip, peerPort)))
                mismatch = true;
        }

        // Si notre adresse est privée, on est derrière un NAT : on passe sur 4500 par précaution
        bool natDetected = mismatch || IsPrivate(localIp);

        return new IkeSaInitResponse(
            ResponderSpi: responderSpi,
            ExchangeType: raw[18],
            Flags: raw[19],
            Raw: raw,
            RequestRaw: request,
            Address: ip,
            NatDetected: natDetected);
    }

    // Attend LA réponse IKE à notre requête : même SPI initiateur, bit « Response », même Message ID,
    // longueur cohérente. Tout le reste (keepalive, ESP, paquet usurpé ou sans rapport, requête du
    // FortiGate) est ignoré au lieu d'interrompre la connexion. Renvoie le message IKE sans marqueur.
    // accept : contrôle supplémentaire (ICV des échanges chiffrés, format de SA_INIT). Un paquet qui a le bon
    // en-tête mais échoue ce contrôle est écarté et l'attente continue jusqu'au délai (RFC 7296 §2.21) : un
    // paquet usurpé ne peut pas faire échouer l'échange.
    public static async Task<byte[]> ReceiveResponseAsync(
        IkeChannel channel, int timeoutMs, ulong initiatorSpi, uint messageId, Func<byte[], bool>? accept = null)
    {
        using var cts = new CancellationTokenSource(timeoutMs);
        try
        {
            while (true)
            {
                var p = await channel.ReceiveAsync(cts.Token);
                if (p.Kind == IkePacketKind.Ike && IsResponseTo(p.Data, 0, initiatorSpi, messageId)
                    && (accept is null || accept(p.Data)))
                    return p.Data;
            }
        }
        catch (OperationCanceledException)
        {
            throw new TimeoutException(Loc.T($"Pas de réponse de {channel.Peer} ({channel.Description}) après {timeoutMs} ms.",
                                             $"No response from {channel.Peer} ({channel.Description}) after {timeoutMs} ms."));
        }
    }

    internal static bool IsResponseTo(byte[] b, int offset, ulong initiatorSpi, uint messageId)
    {
        if (b.Length < offset + IkeHeader.Size) return false;
        var h = b.AsSpan(offset);
        return BinaryPrimitives.ReadUInt64BigEndian(h) == initiatorSpi
            && (h[19] & IkeConstants.FlagResponse) != 0
            && BinaryPrimitives.ReadUInt32BigEndian(h[20..]) == messageId
            && BinaryPrimitives.ReadUInt32BigEndian(h[24..]) == (uint)(b.Length - offset);
    }

    // Hash NAT-D (SHA-1 de SPIi | SPIr | IP | port)
    public static byte[] NatHash(ulong spiI, ulong spiR, IPAddress ip, int port)
    {
        byte[] data = new byte[8 + 8 + 4 + 2];
        BinaryPrimitives.WriteUInt64BigEndian(data.AsSpan(0), spiI);
        BinaryPrimitives.WriteUInt64BigEndian(data.AsSpan(8), spiR);
        ip.GetAddressBytes().CopyTo(data, 16);
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(20), (ushort)port);
        return SHA1.HashData(data);
    }

    // Payload Notify : protocol (0), spiSize (0), type, data
    private static byte[] NotifyBody(ushort type, byte[] data)
    {
        var b = new byte[4 + data.Length];
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(2), type);
        data.CopyTo(b, 4);
        return b;
    }

    // Adresse locale utilisée pour joindre le FortiGate (sans rien envoyer)
    private static IPAddress GetLocalAddressFor(IPAddress peer)
    {
        using var probe = new UdpClient();
        probe.Connect(peer, 500);
        return ((IPEndPoint)probe.Client.LocalEndPoint!).Address;
    }

    private static bool IsPrivate(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return b[0] == 10
            || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
            || (b[0] == 192 && b[1] == 168);
    }
}