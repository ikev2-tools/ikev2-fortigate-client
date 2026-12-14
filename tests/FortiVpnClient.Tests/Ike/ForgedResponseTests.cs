using System.Net;
using System.Security.Cryptography;
using FortiVpnClient.Core.Ike;

namespace FortiVpnClient.Tests.Ike;

// Canal factice : rend les paquets préparés, puis attend (jusqu'à l'annulation)
internal sealed class ScriptedChannel : IkeChannel
{
    private readonly Queue<IkePacket> _packets;
    public List<byte[]> Sent { get; } = new();

    public ScriptedChannel(params byte[][] ikeMessages) : base(IPAddress.Parse("203.0.113.10"))
        => _packets = new Queue<IkePacket>(ikeMessages.Select(m => new IkePacket(IkePacketKind.Ike, m)));

    public override bool IsTcp => true;
    public override string Description => "test";
    public override IPEndPoint LocalEndPoint => new(IPAddress.Parse("192.0.2.5"), 40000);
    public override int PeerPort => 443;
    public override Task SendIkeAsync(byte[] message) { Sent.Add(message); return Task.CompletedTask; }
    public override void SendEsp(byte[] esp) { }
    public override Task SendKeepaliveAsync() => Task.CompletedTask;

    public override async Task<IkePacket> ReceiveAsync(CancellationToken ct)
    {
        if (_packets.Count > 0) return _packets.Dequeue();
        await Task.Delay(Timeout.Infinite, ct);
        throw new OperationCanceledException();
    }

    public override void Dispose() { }
}

public class ForgedResponseTests
{
    private const ulong SpiI = 0x1122334455667788, SpiR = 0x99AABBCCDDEEFF00;

    // Clés symétriques : un message construit avec les clés « initiateur » se vérifie avec les clés « répondeur »
    private static IkeKeyMaterial Keys()
    {
        byte[] k() => Enumerable.Repeat((byte)7, 32).ToArray();
        return new IkeKeyMaterial(k(), k(), k(), k(), k(), k(), k());
    }

    private static byte[] Response(IkeKeyMaterial keys, uint msgId) =>
        IkeLogin.BuildSkMessage(SpiI, SpiR, keys, IkeConstants.ExchangeIkeAuth, IkeConstants.FlagResponse, msgId,
            PayloadType.Notify, IkePayloads.Chain((PayloadType.Notify, new byte[] { 0, 0, 0x40, 0x01 })));

    private static byte[] Tampered(byte[] m)
    {
        var f = (byte[])m.Clone();
        f[^1] ^= 1;   // ICV faux
        return f;
    }

    [Fact]
    public void Authentic_Message_Is_Recognised()
    {
        var keys = Keys();
        var good = Response(keys, 2);
        Assert.True(IkeLogin.IsAuthentic(good, keys));
        Assert.False(IkeLogin.IsAuthentic(Tampered(good), keys));
        Assert.False(IkeLogin.IsAuthentic(good[..^16], keys));             // tronqué
        Assert.False(IkeLogin.IsAuthentic(new byte[IkeHeader.Size], keys)); // sans payload SK
    }

    [Fact]
    public async Task Forged_Response_Is_Skipped_And_The_Real_One_Is_Kept()
    {
        var keys = Keys();
        var good = Response(keys, 2);
        var channel = new ScriptedChannel(Tampered(good), good);
        byte[] got = await IkeTransport.ReceiveResponseAsync(channel, 2000, SpiI, 2, r => IkeLogin.IsAuthentic(r, keys));
        Assert.Equal(good, got);
        Assert.NotEmpty(IkeLogin.DecryptInner(got, keys));
    }

    [Fact]
    public async Task Only_Forged_Responses_End_In_Timeout()
    {
        var keys = Keys();
        var channel = new ScriptedChannel(Tampered(Response(keys, 2)));
        await Assert.ThrowsAsync<TimeoutException>(() =>
            IkeTransport.ReceiveResponseAsync(channel, 300, SpiI, 2, r => IkeLogin.IsAuthentic(r, keys)));
    }

    // Réponse SA_INIT : notre propre proposition, clé DH du groupe 20, nonce
    private static byte[] SaInitResponse(byte[] keBody) =>
        IkeHeader.Build(SpiI, SpiR, PayloadType.SA, IkeConstants.ExchangeIkeSaInit, IkeConstants.FlagResponse, 0,
            IkePayloads.Chain(
                (PayloadType.SA, IkePayloads.BuildSaInitBody()),
                (PayloadType.KE, keBody),
                (PayloadType.Nonce, RandomNumberGenerator.GetBytes(32))));

    [Fact]
    public async Task Malformed_SaInit_Response_Is_Skipped()
    {
        byte[] good = SaInitResponse(IkePayloads.BuildKeBody(IkePayloads.DhGroup20, new byte[96]));
        byte[] malformed = SaInitResponse(new byte[] { 0, 20 });   // KE tronqué
        var channel = new ScriptedChannel(malformed, good);
        using var kex = new IkeKeyExchange();
        var r = await IkeTransport.SendSaInitAsync(channel, SpiI, kex, IkePayloads.NewNonce(), timeoutMs: 2000);
        Assert.Equal(good, r.Raw);
        Assert.Equal(SpiR, r.ResponderSpi);
    }

    [Fact]
    public async Task Only_Malformed_SaInit_Reports_The_Format_Problem()
    {
        var channel = new ScriptedChannel(SaInitResponse(new byte[] { 0, 20 }));
        using var kex = new IkeKeyExchange();
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            IkeTransport.SendSaInitAsync(channel, SpiI, kex, IkePayloads.NewNonce(), timeoutMs: 300));
    }

    [Theory]
    [InlineData(new byte[] { 0, 0, 0, 0 })]                                  // proposition trop courte
    [InlineData(new byte[] { 0, 0, 0, 20, 1, 1, 0, 1 })]                     // 1 transform annoncé, absent
    [InlineData(new byte[] { 0, 0, 0, 20, 1, 1, 0, 1, 0, 0, 0, 200, 1, 0, 0, 12 })]   // longueur de transform hors limites
    [InlineData(new byte[] { 0, 0, 0, 20, 1, 1, 0, 1, 0, 0, 0, 12, 1, 0, 0, 12, 0, 1, 0, 9 })] // attribut TLV hors limites
    public void Truncated_Proposal_Is_Invalid_Data(byte[] body) =>
        Assert.Throws<InvalidDataException>(() => IkeParser.ParseFirstProposal(body));
}
