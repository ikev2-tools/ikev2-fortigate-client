using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Esp;

// Paquets ESP (RFC 4303) : AES-256-CBC + HMAC-SHA2-256-128, sans ESN, anti-rejeu sur 64 positions
public sealed class EspSession
{
    private const int IvLen = 16;
    private const int IcvLen = 16;
    private const int BlockLen = 16;
    private const byte NextHeaderIpv4 = 4;

    private readonly uint _spiOut;
    private readonly uint _spiIn;
    private readonly byte[] _encOut, _intOut, _encIn, _intIn;
    private readonly object _lock = new();
    private uint _seqOut;
    private uint _seqInHighest;
    private ulong _window;

    // Diagnostic : causes de rejet des paquets entrants (lues par le statut et les diagnostics)
    public int RejectedFormat, RejectedSpi, RejectedIcv, RejectedReplay, RejectedPadding;
    public uint LastSpiSeen;
    public uint ExpectedSpi => _spiIn;

    public EspSession(ChildSaKeys k)
    {
        _spiOut = k.ResponderSpi;
        _spiIn = k.InitiatorSpi;
        _encOut = k.EncrInitToResp;
        _intOut = k.IntegInitToResp;
        _encIn = k.EncrRespToInit;
        _intIn = k.IntegRespToInit;
    }

    // Paquet IP complet -> paquet ESP (SPI | Seq | IV | chiffré | ICV)
    public byte[] Encrypt(byte[] ip)
    {
        uint seq;
        lock (_lock)
        {
            if (_seqOut == uint.MaxValue)
                throw new InvalidOperationException(Loc.T("Numéro de séquence épuisé : renégociation nécessaire.",
                                                          "Sequence number exhausted: renegotiation required."));
            seq = ++_seqOut;
        }

        // Padding : le total (données + padding + 2 octets de fin) est un multiple de 16
        int padLen = (BlockLen - (ip.Length + 2) % BlockLen) % BlockLen;
        byte[] plain = new byte[ip.Length + padLen + 2];
        ip.CopyTo(plain, 0);
        for (int i = 0; i < padLen; i++)
            plain[ip.Length + i] = (byte)(i + 1);
        plain[^2] = (byte)padLen;
        plain[^1] = NextHeaderIpv4;

        byte[] iv = RandomNumberGenerator.GetBytes(IvLen);
        byte[] cipher = AesCbc(_encOut, iv, plain, encrypt: true);

        byte[] pkt = new byte[8 + IvLen + cipher.Length + IcvLen];
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(0), _spiOut);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(4), seq);
        iv.CopyTo(pkt, 8);
        cipher.CopyTo(pkt, 8 + IvLen);

        int icvOff = pkt.Length - IcvLen;
        HMACSHA256.HashData(_intOut, pkt.AsSpan(0, icvOff)).AsSpan(0, IcvLen).CopyTo(pkt.AsSpan(icvOff));
        return pkt;
    }

    // Paquet ESP entrant -> paquet IP, ou null si rejeté (mauvais SPI, ICV invalide, rejeu, format)
    public byte[]? Decrypt(byte[] pkt)
    {
        if (pkt.Length < 8 + IvLen + BlockLen + IcvLen)
        {
            RejectedFormat++;
            return null;
        }
        LastSpiSeen = BinaryPrimitives.ReadUInt32BigEndian(pkt);
        if (LastSpiSeen != _spiIn)
        {
            RejectedSpi++;
            return null;
        }

        uint seq = BinaryPrimitives.ReadUInt32BigEndian(pkt.AsSpan(4));
        int icvOff = pkt.Length - IcvLen;

        byte[] expected = HMACSHA256.HashData(_intIn, pkt.AsSpan(0, icvOff)).AsSpan(0, IcvLen).ToArray();
        if (!CryptographicOperations.FixedTimeEquals(expected, pkt.AsSpan(icvOff)))
        {
            RejectedIcv++;
            return null;
        }

        lock (_lock)
        {
            if (!ReplayCheckAndUpdate(seq))
            {
                RejectedReplay++;
                return null;
            }
        }

        byte[] iv = pkt[8..(8 + IvLen)];
        byte[] cipher = pkt[(8 + IvLen)..icvOff];
        if (cipher.Length % BlockLen != 0)
        {
            RejectedFormat++;
            return null;
        }

        byte[] plain = AesCbc(_encIn, iv, cipher, encrypt: false);
        int padLen = plain[^2];
        if (plain[^1] != NextHeaderIpv4 || padLen + 2 > plain.Length)
        {
            RejectedPadding++;
            return null;
        }

        return plain[..^(padLen + 2)];
    }

    // Fenêtre glissante de 64 positions (RFC 4303, section 3.4.3)
    private bool ReplayCheckAndUpdate(uint seq)
    {
        if (seq == 0)
            return false;

        if (seq > _seqInHighest)
        {
            uint diff = seq - _seqInHighest;
            _window = diff >= 64 ? 0 : _window << (int)diff;
            _window |= 1;
            _seqInHighest = seq;
            return true;
        }

        uint back = _seqInHighest - seq;
        if (back >= 64)
            return false;

        ulong bit = 1UL << (int)back;
        if ((_window & bit) != 0)
            return false;

        _window |= bit;
        return true;
    }

    private static byte[] AesCbc(byte[] key, byte[] iv, byte[] data, bool encrypt)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.IV = iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        using var transform = encrypt ? aes.CreateEncryptor() : aes.CreateDecryptor();
        return transform.TransformFinalBlock(data, 0, data.Length);
    }
}