using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Esp;

// Paquets ESP (RFC 4303), sans ESN, anti-rejeu sur 64 positions :
// - AES-CBC + HMAC (RFC 3602 / 4868) : SPI | Seq | IV (16) | chiffré | ICV tronqué
// - AES-GCM (RFC 4106) : SPI | Seq | IV (8) | chiffré | tag (16), données associées = SPI | Seq
public sealed class EspSession
{
    private const byte NextHeaderIpv4 = 4;

    private readonly uint _spiOut;
    private readonly uint _spiIn;
    private readonly byte[] _encOut, _intOut, _encIn, _intIn;
    private readonly bool _aead;
    private readonly IntegrityAlgorithm _integ;
    private readonly int _ivLen, _icvLen, _align;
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
        _aead = CryptoAlgorithms.IsAead(k.Suite.Encryption);
        _integ = k.Suite.Integrity;
        _ivLen = _aead ? CryptoAlgorithms.GcmIvLength : CryptoAlgorithms.CbcIvLength;
        _icvLen = _aead ? CryptoAlgorithms.GcmTagLength : CryptoAlgorithms.IcvLength(_integ);
        _align = _aead ? 4 : CryptoAlgorithms.AesBlock;   // GCM : alignement sur 4 octets seulement
    }

    // Paquet IP complet -> paquet ESP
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

        // Padding : le total (données + padding + 2 octets de fin) est aligné sur le bloc
        int padLen = (_align - (ip.Length + 2) % _align) % _align;
        byte[] plain = new byte[ip.Length + padLen + 2];
        ip.CopyTo(plain, 0);
        for (int i = 0; i < padLen; i++)
            plain[ip.Length + i] = (byte)(i + 1);
        plain[^2] = (byte)padLen;
        plain[^1] = NextHeaderIpv4;

        byte[] pkt = new byte[8 + _ivLen + plain.Length + _icvLen];
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(0), _spiOut);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(4), seq);
        var p = pkt.AsSpan();

        if (_aead)
        {
            // IV unique par paquet sans aléa : le numéro de séquence (jamais réutilisé avec cette clé)
            BinaryPrimitives.WriteUInt64BigEndian(p.Slice(8, 8), seq);
            CryptoAlgorithms.GcmSeal(_encOut, p.Slice(8, 8), plain,
                p.Slice(16, plain.Length), p.Slice(16 + plain.Length, _icvLen), p[..8]);
        }
        else
        {
            byte[] iv = RandomNumberGenerator.GetBytes(_ivLen);
            iv.CopyTo(pkt, 8);
            CryptoAlgorithms.AesCbc(_encOut, iv, plain, encrypt: true).CopyTo(pkt, 8 + _ivLen);
            int icvOff = pkt.Length - _icvLen;
            CryptoAlgorithms.Icv(_integ, _intOut, p[..icvOff]).CopyTo(pkt, icvOff);
        }
        return pkt;
    }

    // Paquet ESP entrant -> paquet IP, ou null si rejeté (mauvais SPI, ICV invalide, rejeu, format)
    public byte[]? Decrypt(byte[] pkt)
    {
        int minCipher = _aead ? 4 : CryptoAlgorithms.AesBlock;
        if (pkt.Length < 8 + _ivLen + minCipher + _icvLen)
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
        int icvOff = pkt.Length - _icvLen;
        int cipherLen = icvOff - 8 - _ivLen;
        if (cipherLen % _align != 0)
        {
            RejectedFormat++;
            return null;
        }

        byte[] plain;
        if (_aead)
        {
            plain = new byte[cipherLen];
            try
            {
                CryptoAlgorithms.GcmOpen(_encIn, pkt.AsSpan(8, _ivLen), pkt.AsSpan(8 + _ivLen, cipherLen),
                    pkt.AsSpan(icvOff), plain, pkt.AsSpan(0, 8));
            }
            catch (CryptographicException)
            {
                RejectedIcv++;
                return null;
            }
        }
        else
        {
            byte[] expected = CryptoAlgorithms.Icv(_integ, _intIn, pkt.AsSpan(0, icvOff));
            if (!CryptographicOperations.FixedTimeEquals(expected, pkt.AsSpan(icvOff)))
            {
                RejectedIcv++;
                return null;
            }
            plain = null!;
        }

        // Fenêtre anti-rejeu mise à jour seulement après vérification de l'authenticité
        lock (_lock)
        {
            if (!ReplayCheckAndUpdate(seq))
            {
                RejectedReplay++;
                return null;
            }
        }

        if (!_aead)
            plain = CryptoAlgorithms.AesCbc(_encIn, pkt[8..(8 + _ivLen)], pkt[(8 + _ivLen)..icvOff], encrypt: false);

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
}
