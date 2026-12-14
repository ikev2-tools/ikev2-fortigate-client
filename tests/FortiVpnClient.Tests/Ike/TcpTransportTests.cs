using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Ike;

// Encapsulation TCP (RFC 9329) : préfixe « IKETCP », trames [longueur 2 octets][données],
// marqueur non-ESP devant l'IKE, ESP brut.
public class TcpTransportTests
{
    [Fact]
    public void IkeFrame_HasLengthAndMarker()
    {
        byte[] msg = { 1, 2, 3 };
        byte[] frame = Framing.TcpFrame(msg, ike: true);
        Assert.Equal(new byte[] { 0, 9, 0, 0, 0, 0, 1, 2, 3 }, frame);
    }

    [Fact]
    public void EspFrame_HasLengthOnly()
    {
        byte[] esp = { 0xAA, 0xBB, 0xCC, 0xDD, 5 };
        Assert.Equal(new byte[] { 0, 7, 0xAA, 0xBB, 0xCC, 0xDD, 5 }, Framing.TcpFrame(esp, ike: false));
    }

    [Fact]
    public void Frame_TooLarge_Throws() =>
        Assert.Throws<InvalidOperationException>(() => Framing.TcpFrame(new byte[65534], ike: true));

    [Fact]
    public void Classify_MarkerMeansIke_OtherwiseEsp()
    {
        var ike = Framing.Classify(new byte[] { 0, 0, 0, 0, 7, 8 });
        Assert.Equal(IkePacketKind.Ike, ike.Kind);
        Assert.Equal(new byte[] { 7, 8 }, ike.Data);

        var esp = Framing.Classify(new byte[] { 0, 0, 0, 1, 7, 8 });
        Assert.Equal(IkePacketKind.Esp, esp.Kind);
        Assert.Equal(6, esp.Data.Length);
    }

    [Fact]
    public async Task Channel_TalksRfc9329_OverLoopback()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        try
        {
            var acceptTask = listener.AcceptTcpClientAsync();
            using var channel = await TcpIkeChannel.ConnectAsync(IPAddress.Loopback, port);
            using var server = await acceptTask;
            var s = server.GetStream();

            // Préfixe d'ouverture du flux
            var prefix = new byte[6];
            await s.ReadExactlyAsync(prefix);
            Assert.Equal("IKETCP"u8.ToArray(), prefix);

            // Client -> serveur : IKE (avec marqueur), puis ESP (sans)
            await channel.SendIkeAsync(new byte[] { 9, 9 });
            channel.SendEsp(new byte[] { 0x11, 0x22, 0x33, 0x44 });
            var got = new byte[8 + 6];
            await s.ReadExactlyAsync(got);
            Assert.Equal(new byte[] { 0, 8, 0, 0, 0, 0, 9, 9, 0, 6, 0x11, 0x22, 0x33, 0x44 }, got);

            // Serveur -> client : trame vide ignorée, IKE, ESP
            await s.WriteAsync(new byte[] { 0, 2 });
            await s.WriteAsync(new byte[] { 0, 7, 0, 0, 0, 0, 5 });
            await s.WriteAsync(new byte[] { 0, 6, 0xDE, 0xAD, 0xBE, 0xEF });

            using var cts = new CancellationTokenSource(5000);
            var p1 = await channel.ReceiveAsync(cts.Token);
            Assert.Equal(IkePacketKind.Ike, p1.Kind);
            Assert.Equal(new byte[] { 5 }, p1.Data);
            var p2 = await channel.ReceiveAsync(cts.Token);
            Assert.Equal(IkePacketKind.Esp, p2.Kind);
            Assert.Equal(new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }, p2.Data);

            // Fermeture par le serveur : la réception le signale (IOException), sans bloquer
            server.Close();
            await Assert.ThrowsAsync<IOException>(() => channel.ReceiveAsync(cts.Token));
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task Channel_ConnectionRefused_Throws()
    {
        // Port libre puis fermé : personne n'écoute
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        await Assert.ThrowsAnyAsync<SocketException>(() => TcpIkeChannel.ConnectAsync(IPAddress.Loopback, port));
    }

    [Fact]
    public void Profile_TcpPort_Validated()
    {
        var p = new VpnProfile { Name = "Client", Server = "vpn.example.com", Identity = "user", Transport = VpnTransport.Tcp, TcpPort = 0 };
        Assert.NotEmpty(p.Validate());
        p.TcpPort = 443;
        Assert.Empty(p.Validate());
        p.Transport = VpnTransport.Udp;
        p.TcpPort = 0;   // ignoré en UDP
        Assert.Empty(p.Validate());
    }

    [Fact]
    public void Profile_OldJson_DefaultsToUdp()
    {
        var p = System.Text.Json.JsonSerializer.Deserialize<VpnProfile>("""{"Name":"x","Server":"1.2.3.4","Identity":"u","Subnets":[]}""")!;
        Assert.Equal(VpnTransport.Udp, p.Transport);
        Assert.Equal(443, p.TcpPort);
    }
}
