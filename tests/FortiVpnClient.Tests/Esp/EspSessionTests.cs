using System.Security.Cryptography;
using FortiVpnClient.Core.Esp;
using FortiVpnClient.Core.Ike;

namespace FortiVpnClient.Tests.Esp;

// Vérifie le format ESP sans FortiGate : deux sessions « miroir » (nous / le pair)
public class EspSessionTests
{
    private static (EspSession Us, EspSession Peer) CreatePair()
    {
        byte[] encIR = RandomNumberGenerator.GetBytes(32), intIR = RandomNumberGenerator.GetBytes(32);
        byte[] encRI = RandomNumberGenerator.GetBytes(32), intRI = RandomNumberGenerator.GetBytes(32);
        const uint spiOfPeer = 0x11111111, spiOfUs = 0x22222222;

        var us = new EspSession(new ChildSaKeys(encIR, intIR, encRI, intRI, spiOfPeer, spiOfUs));
        // Le pair : sens inversés
        var peer = new EspSession(new ChildSaKeys(encRI, intRI, encIR, intIR, spiOfUs, spiOfPeer));
        return (us, peer);
    }

    private static byte[] FakeIpv4Packet(int length)
    {
        byte[] p = RandomNumberGenerator.GetBytes(length);
        p[0] = 0x45;   // IPv4, en-tête de 20 octets
        return p;
    }

    [Theory]
    [InlineData(20)]
    [InlineData(60)]
    [InlineData(1400)]
    public void Encrypt_puis_Decrypt_redonne_le_paquet(int length)
    {
        var (us, peer) = CreatePair();
        byte[] ip = FakeIpv4Packet(length);

        byte[]? back = peer.Decrypt(us.Encrypt(ip));

        Assert.NotNull(back);
        Assert.Equal(ip, back);
    }

    [Fact]
    public void Paquet_ESP_commence_par_le_SPI_sans_marqueur_NAT_T()
    {
        var (us, _) = CreatePair();
        byte[] pkt = us.Encrypt(FakeIpv4Packet(60));

        Assert.Equal(new byte[] { 0x11, 0x11, 0x11, 0x11 }, pkt[..4]);
        Assert.Equal(new byte[] { 0, 0, 0, 1 }, pkt[4..8]);   // premier numéro de séquence
    }

    [Fact]
    public void Rejeu_est_rejete()
    {
        var (us, peer) = CreatePair();
        byte[] pkt = us.Encrypt(FakeIpv4Packet(60));

        Assert.NotNull(peer.Decrypt(pkt));
        Assert.Null(peer.Decrypt(pkt));
        Assert.Equal(1, peer.RejectedReplay);
    }

    [Fact]
    public void Paquet_modifie_est_rejete_par_l_ICV()
    {
        var (us, peer) = CreatePair();
        byte[] pkt = us.Encrypt(FakeIpv4Packet(60));
        pkt[30] ^= 0x01;

        Assert.Null(peer.Decrypt(pkt));
        Assert.Equal(1, peer.RejectedIcv);
    }

    [Fact]
    public void Mauvais_SPI_est_rejete()
    {
        var (us, _) = CreatePair();
        var (_, otherPeer) = CreatePair();
        byte[] pkt = us.Encrypt(FakeIpv4Packet(60));
        pkt[0] = 0x99;

        Assert.Null(otherPeer.Decrypt(pkt));
        Assert.Equal(1, otherPeer.RejectedSpi);
    }
}
