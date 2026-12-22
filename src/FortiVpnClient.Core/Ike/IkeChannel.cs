using System;
using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Ike;

public enum IkePacketKind { Ike, Esp, Keepalive }

// Paquet reçu du FortiGate, déjà débarrassé de son encapsulation (marqueur non-ESP, en-tête TCP)
public readonly record struct IkePacket(IkePacketKind Kind, byte[] Data);

// Transport IKE + ESP vers le FortiGate : UDP (500 puis 4500, RFC 3948) ou TCP (RFC 9329, « IPsec over TCP »).
// Toute la session (SA_INIT, IKE_AUTH, ESP, DPD, Delete) passe par le même canal.
public abstract class IkeChannel : IDisposable
{
    protected IkeChannel(IPAddress peer) => Peer = peer;

    public IPAddress Peer { get; }
    public abstract bool IsTcp { get; }
    public abstract string Description { get; }        // « UDP 4500 », « TCP 443 »
    public abstract IPEndPoint LocalEndPoint { get; }  // pour la détection NAT
    public abstract int PeerPort { get; }              // port actuel du FortiGate

    public abstract Task SendIkeAsync(byte[] message);
    public abstract void SendEsp(byte[] esp);
    public abstract Task SendKeepaliveAsync();          // keepalive NAT-T (UDP seulement)
    public abstract Task<IkePacket> ReceiveAsync(CancellationToken ct);

    // UDP : passe de 500 à 4500 après SA_INIT (NAT-T). TCP : rien à faire
    public virtual void UseNatTraversalPort() { }

    public abstract void Dispose();
}

public sealed class UdpIkeChannel : IkeChannel
{
    private const int SioUdpConnReset = -1744830452;   // 0x9800000C
    private readonly UdpClient _udp;
    private int _port = 500;

    public UdpIkeChannel(IPAddress peer) : base(peer)
    {
        _udp = new UdpClient(0);
        // Windows uniquement : sans cela, un ICMP « port injoignable » casse les réceptions UDP suivantes.
        // Code de contrôle propre à Windows (inexistant et sans objet sous Linux).
        if (OperatingSystem.IsWindows())
            _udp.Client.IOControl(SioUdpConnReset, new byte[] { 0 }, null);
    }

    public override bool IsTcp => false;
    public override string Description => $"UDP {_port}";
    public override IPEndPoint LocalEndPoint => (IPEndPoint)_udp.Client.LocalEndPoint!;
    public override int PeerPort => _port;
    public override void UseNatTraversalPort() => _port = 4500;

    public override async Task SendIkeAsync(byte[] message)
    {
        // Sur 4500, un message IKE commence par le marqueur non-ESP (4 octets nuls)
        byte[] wire = _port == 4500 ? Framing.WithMarker(message) : message;
        await _udp.SendAsync(wire, wire.Length, new IPEndPoint(Peer, _port));
    }

    // RFC 3948 : l'ESP sur UDP 4500 commence directement par le SPI, SANS marqueur
    public override void SendEsp(byte[] esp) => _udp.Send(esp, esp.Length, new IPEndPoint(Peer, 4500));

    public override async Task SendKeepaliveAsync()
    {
        byte[] keepalive = { 0xFF };
        await _udp.SendAsync(keepalive, 1, new IPEndPoint(Peer, 4500));
    }

    public override async Task<IkePacket> ReceiveAsync(CancellationToken ct)
    {
        while (true)
        {
            UdpReceiveResult r;
            try { r = await _udp.ReceiveAsync(ct); }
            catch (SocketException) { continue; }

            if (!r.RemoteEndPoint.Address.Equals(Peer))
                continue;
            byte[] d = r.Buffer;
            if (r.RemoteEndPoint.Port == 500)
                return new IkePacket(IkePacketKind.Ike, d);
            if (r.RemoteEndPoint.Port != 4500)
                continue;
            if (d.Length == 1 && d[0] == 0xFF)
                return new IkePacket(IkePacketKind.Keepalive, d);
            return Framing.Classify(d);
        }
    }

    public override void Dispose() => _udp.Dispose();
}

// RFC 9329 (ex-8229) : flux TCP ouvert par « IKETCP », puis trames [longueur 2 octets, longueur incluse][données].
// Données = marqueur non-ESP + message IKE, ou paquet ESP brut. Pas de keepalive NAT-T sur TCP.
// Compatible FortiGate « transport tcp » (FortiOS 7.4.6+, fortinet-esp désactivé), comme FortiClient.
public sealed class TcpIkeChannel : IkeChannel
{
    private static readonly byte[] StreamPrefix = "IKETCP"u8.ToArray();
    private const int MaxQueued = 4096;
    // Plafond en octets de la file (4096 trames x 64 Ko feraient 256 Mo) : au-delà, trame abandonnée comme
    // lorsque la file est pleine (DropWrite). 4 Mo laissent largement passer un débit normal.
    internal const long MaxQueuedBytes = 4L * 1024 * 1024;
    private long _queuedBytes;

    private readonly TcpClient _tcp;
    private readonly NetworkStream _stream;
    private readonly object _writeLock = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly Channel<IkePacket> _inbound = Channel.CreateBounded<IkePacket>(
        new BoundedChannelOptions(MaxQueued) { FullMode = BoundedChannelFullMode.DropWrite, SingleReader = false, SingleWriter = true });
    private readonly int _port;

    private TcpIkeChannel(IPAddress peer, int port, TcpClient tcp) : base(peer)
    {
        _port = port;
        _tcp = tcp;
        _stream = tcp.GetStream();
        _ = Task.Run(ReadLoopAsync);
    }

    public static async Task<TcpIkeChannel> ConnectAsync(IPAddress peer, int port, int timeoutMs = 8000, CancellationToken ct = default)
    {
        var tcp = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
        tcp.Client.SendTimeout = 15_000;   // écriture bloquée trop longtemps = lien mort
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);
            try { await tcp.ConnectAsync(peer, port, cts.Token); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw new TimeoutException(Loc.T($"Pas de réponse de {peer} sur TCP {port} après {timeoutMs} ms.",
                                                 $"No response from {peer} on TCP {port} after {timeoutMs} ms."));
            }
            await tcp.GetStream().WriteAsync(StreamPrefix, ct);
            return new TcpIkeChannel(peer, port, tcp);
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    public override bool IsTcp => true;
    public override string Description => $"TCP {_port}";
    public override IPEndPoint LocalEndPoint => (IPEndPoint)_tcp.Client.LocalEndPoint!;
    public override int PeerPort => _port;

    public override Task SendIkeAsync(byte[] message)
    {
        Write(Framing.TcpFrame(message, ike: true));
        return Task.CompletedTask;
    }

    public override void SendEsp(byte[] esp) => Write(Framing.TcpFrame(esp, ike: false));

    public override Task SendKeepaliveAsync() => Task.CompletedTask;

    // Une trame entière à la fois : l'ESP (thread sortant) et l'IKE (DPD, réponses) ne doivent pas s'entremêler
    private void Write(byte[] frame)
    {
        lock (_writeLock)
            _stream.Write(frame);
    }

    public override async Task<IkePacket> ReceiveAsync(CancellationToken ct)
    {
        try
        {
            var packet = await _inbound.Reader.ReadAsync(ct);
            Interlocked.Add(ref _queuedBytes, -packet.Data.Length);
            return packet;
        }
        catch (ChannelClosedException ex)
        {
            throw new IOException(ex.InnerException?.Message ?? Loc.T("Connexion TCP fermée.", "TCP connection closed."), ex.InnerException);
        }
    }

    // Lecteur unique du flux : découpe les trames et les range dans la file
    private async Task ReadLoopAsync()
    {
        var header = new byte[2];
        Exception? error = null;
        try
        {
            while (true)
            {
                await _stream.ReadExactlyAsync(header, _cts.Token);
                int length = BinaryPrimitives.ReadUInt16BigEndian(header);
                if (length < 2)
                    throw new InvalidDataException(Loc.T($"Trame TCP invalide (longueur {length}).", $"Invalid TCP frame (length {length})."));
                if (length == 2)
                    continue;   // trame vide : ignorée
                var data = new byte[length - 2];
                await _stream.ReadExactlyAsync(data, _cts.Token);
                var packet = data.Length == 1 && data[0] == 0xFF
                    ? new IkePacket(IkePacketKind.Keepalive, data)
                    : Framing.Classify(data);
                // Plafond en octets : trame abandonnée si la file est déjà trop lourde (lecteur trop lent ou flot)
                if (!TryReserve(ref _queuedBytes, packet.Data.Length, MaxQueuedBytes))
                    continue;
                if (!_inbound.Writer.TryWrite(packet))
                    Interlocked.Add(ref _queuedBytes, -packet.Data.Length);   // file pleine en nombre : abandonnée aussi
            }
        }
        catch (EndOfStreamException) { error = new IOException(Loc.T("Le FortiGate a fermé la connexion TCP.", "The FortiGate closed the TCP connection.")); }
        catch (OperationCanceledException) { error = new ObjectDisposedException(nameof(TcpIkeChannel)); }
        catch (ObjectDisposedException ex) { error = ex; }
        catch (Exception ex) { error = new IOException(Loc.T($"Connexion TCP interrompue : {ex.Message}", $"TCP connection interrupted: {ex.Message}"), ex); }
        finally
        {
            _inbound.Writer.TryComplete(error);
        }
    }

    // Réserve size octets dans la file si le total reste sous le plafond (un seul écrivain : le lecteur du flux)
    internal static bool TryReserve(ref long queued, int size, long cap)
    {
        if (Interlocked.Read(ref queued) + size > cap)
            return false;
        Interlocked.Add(ref queued, size);
        return true;
    }

    public override void Dispose()
    {
        _cts.Cancel();
        _tcp.Dispose();
        _cts.Dispose();
    }
}

public sealed record IkeStart(IkeChannel Channel, IkeSaInitResponse SaInit, ulong Spi, byte[] Nonce);

// Ouvre le canal choisi dans le profil et fait le SA_INIT. Auto : UDP d'abord, puis TCP si l'UDP ne répond pas.
// onChannel : reçoit chaque canal ouvert (l'appelant le ferme, y compris en cas d'échec ou d'annulation).
public static class IkeConnector
{
    public static async Task<IkeStart> StartAsync(
        string server, Profiles.VpnTransport transport, int tcpPort, IkeKeyExchange kex,
        Action<string> log, Action<IkeChannel> onChannel, IkeSuite? suite = null)
    {
        IPAddress ip = await IkeTransport.ResolveAsync(server);

        if (transport != Profiles.VpnTransport.Tcp)
        {
            var udp = new UdpIkeChannel(ip);
            onChannel(udp);
            try
            {
                return await SaInitAsync(udp, kex, suite);
            }
            catch (TimeoutException) when (transport == Profiles.VpnTransport.Auto)
            {
                log(Loc.T($"Pas de réponse en UDP 500 : nouvel essai en TCP {tcpPort}", $"No response on UDP 500: retrying over TCP {tcpPort}"));
                udp.Dispose();
            }
        }

        var tcp = await TcpIkeChannel.ConnectAsync(ip, tcpPort);
        onChannel(tcp);
        return await SaInitAsync(tcp, kex, suite);
    }

    private static async Task<IkeStart> SaInitAsync(IkeChannel channel, IkeKeyExchange kex, IkeSuite? suite)
    {
        byte[] nonce = IkePayloads.NewNonce();
        ulong spi = IkeTransport.NewSpi();
        var saInit = await IkeTransport.SendSaInitAsync(channel, spi, kex, nonce, suite: suite);
        // UDP derrière un NAT : la suite (IKE_AUTH, ESP) passe sur 4500
        if (!channel.IsTcp && saInit.NatDetected)
            channel.UseNatTraversalPort();
        return new IkeStart(channel, saInit, spi, nonce);
    }
}

// Paquet trop grand pour une trame TCP (64 Ko) : seul ce paquet est abandonné, la session continue
public sealed class PacketTooLargeException : Exception
{
    public PacketTooLargeException(string message) : base(message) { }
}

internal static class Framing
{
    public static byte[] WithMarker(byte[] message)
    {
        var wire = new byte[4 + message.Length];
        message.CopyTo(wire, 4);
        return wire;
    }

    // Marqueur non-ESP (4 octets nuls) : IKE ; sinon ESP (commence par un SPI jamais nul)
    public static IkePacket Classify(byte[] d) =>
        d.Length >= 4 && d[0] == 0 && d[1] == 0 && d[2] == 0 && d[3] == 0
            ? new IkePacket(IkePacketKind.Ike, d[4..])
            : new IkePacket(IkePacketKind.Esp, d);

    public static byte[] TcpFrame(byte[] data, bool ike)
    {
        int length = 2 + (ike ? 4 : 0) + data.Length;
        if (length > ushort.MaxValue)
            throw new PacketTooLargeException(Loc.T($"Paquet trop grand pour une trame TCP ({length} octets).",
                                                      $"Packet too large for a TCP frame ({length} bytes)."));
        var frame = new byte[length];
        BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)length);
        data.CopyTo(frame, ike ? 6 : 2);
        return frame;
    }
}
