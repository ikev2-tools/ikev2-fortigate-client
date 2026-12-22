using System;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;

namespace FortiVpnClient.Core.Ike;

// Calculs MS-CHAPv2 (RFC 2759) et MSK (RFC 3079). MD4 et DES viennent de BouncyCastle, le reste de .NET.
public static class IkeMschapv2
{
    private static readonly byte[] Magic1 = Encoding.ASCII.GetBytes("Magic server to client signing constant");
    private static readonly byte[] Magic2 = Encoding.ASCII.GetBytes("Pad to make it do more than one iteration");
    private static readonly byte[] MppeMagic = Encoding.ASCII.GetBytes("This is the MPPE Master Key");
    private static readonly byte[] SendMagic = Encoding.ASCII.GetBytes(
        "On the client side, this is the send key; on the server side, it is the receive key.");
    private static readonly byte[] RecvMagic = Encoding.ASCII.GetBytes(
        "On the client side, this is the receive key; on the server side, it is the send key.");

    // Hash NT : MD4(mot de passe UTF-16LE)
    public static byte[] NtPasswordHash(byte[] passwordUtf16Le) => Md4(passwordUtf16Le);

    // PasswordHashHash = MD4(NtPasswordHash)
    public static byte[] PasswordHashHash(byte[] passwordUtf16Le)
    {
        byte[] ntHash = NtPasswordHash(passwordUtf16Le);
        try { return Md4(ntHash); }
        finally { CryptographicOperations.ZeroMemory(ntHash); }
    }

    // NT-Response sur 24 octets (RFC 2759, section 8.1). Hash NT et clés DES intermédiaires effacés.
    public static byte[] NtResponse(byte[] authChallenge, byte[] peerChallenge, string username, byte[] passwordUtf16Le)
    {
        byte[] ntHash = NtPasswordHash(passwordUtf16Le);
        byte[] challengeHash = ChallengeHash(peerChallenge, authChallenge, username);
        byte[] padded = new byte[21];
        try
        {
            ntHash.CopyTo(padded, 0);

            byte[] result = new byte[24];
            for (int i = 0; i < 3; i++)
            {
                byte[] part = padded.AsSpan(i * 7, 7).ToArray();
                byte[] key = DesKey(part);
                DesEncryptBlock(key, challengeHash).CopyTo(result, i * 8);
                CryptographicOperations.ZeroMemory(part);
                CryptographicOperations.ZeroMemory(key);
            }
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ntHash);
            CryptographicOperations.ZeroMemory(padded);
        }
    }

    // Vérifie la preuve "S=<40 hex>" envoyée par le serveur dans MSCHAPv2 Success (RFC 2759, section 8.7)
    public static bool VerifySuccess(
        string message, byte[] passwordUtf16Le, byte[] authChallenge,
        byte[] peerChallenge, string username, byte[] ntResponse)
    {
        if (message.Length < 42 || !message.StartsWith("S=", StringComparison.Ordinal))
            return false;

        byte[] given;
        try { given = Convert.FromHexString(message.AsSpan(2, 40)); }
        catch (FormatException) { return false; }

        byte[] expected = AuthenticatorResponse(passwordUtf16Le, ntResponse, peerChallenge, authChallenge, username);
        try
        {
            return CryptographicOperations.FixedTimeEquals(given, expected);   // comparaison en temps constant
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expected);
        }
    }

    // MSK de 64 octets : SendKey(16) | RecvKey(16) | 32 octets à zéro (RFC 3079)
    public static byte[] Msk(byte[] passwordUtf16Le, byte[] ntResponse)
    {
        byte[] hashHash = PasswordHashHash(passwordUtf16Le);
        byte[] input = Concat(hashHash, ntResponse, MppeMagic);
        byte[] digest = SHA1.HashData(input);
        byte[] masterKey = digest.AsSpan(0, 16).ToArray();
        byte[] send = AsymmetricStartKey(masterKey, SendMagic);
        byte[] recv = AsymmetricStartKey(masterKey, RecvMagic);
        try
        {
            byte[] msk = new byte[64];
            send.CopyTo(msk, 0);
            recv.CopyTo(msk, 16);
            return msk;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hashHash); CryptographicOperations.ZeroMemory(input); CryptographicOperations.ZeroMemory(digest);
            CryptographicOperations.ZeroMemory(masterKey); CryptographicOperations.ZeroMemory(send); CryptographicOperations.ZeroMemory(recv);
        }
    }

    private static byte[] AuthenticatorResponse(
        byte[] passwordUtf16Le, byte[] ntResponse, byte[] peerChallenge, byte[] authChallenge, string username)
    {
        byte[] hashHash = PasswordHashHash(passwordUtf16Le);
        byte[] input = Concat(hashHash, ntResponse, Magic1);
        byte[] digest1 = SHA1.HashData(input);
        try
        {
            byte[] challenge = ChallengeHash(peerChallenge, authChallenge, username);
            return SHA1.HashData(Concat(digest1, challenge, Magic2));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hashHash); CryptographicOperations.ZeroMemory(input); CryptographicOperations.ZeroMemory(digest1);
        }
    }

    private static byte[] AsymmetricStartKey(byte[] masterKey, byte[] magic)
    {
        byte[] pad1 = new byte[40];
        byte[] pad2 = new byte[40];
        pad2.AsSpan().Fill(0xF2);
        byte[] input = Concat(masterKey, pad1, magic, pad2);
        byte[] digest = SHA1.HashData(input);
        try { return digest.AsSpan(0, 16).ToArray(); }
        finally { CryptographicOperations.ZeroMemory(input); CryptographicOperations.ZeroMemory(digest); }
    }

    // ChallengeHash = SHA1(PeerChallenge | AuthenticatorChallenge | UserName)[0..8]
    private static byte[] ChallengeHash(byte[] peerChallenge, byte[] authChallenge, string username)
    {
        byte[] name = Encoding.ASCII.GetBytes(username);
        byte[] data = Concat(peerChallenge, authChallenge, name);
        return SHA1.HashData(data).AsSpan(0, 8).ToArray();
    }

    // Étend une clé de 7 octets en clé DES de 8 octets avec parité impaire
    private static byte[] DesKey(byte[] k)
    {
        byte[] key = new byte[8];
        key[0] = (byte)(k[0] >> 1);
        key[1] = (byte)(((k[0] & 0x01) << 6) | (k[1] >> 2));
        key[2] = (byte)(((k[1] & 0x03) << 5) | (k[2] >> 3));
        key[3] = (byte)(((k[2] & 0x07) << 4) | (k[3] >> 4));
        key[4] = (byte)(((k[3] & 0x0F) << 3) | (k[4] >> 5));
        key[5] = (byte)(((k[4] & 0x1F) << 2) | (k[5] >> 6));
        key[6] = (byte)(((k[5] & 0x3F) << 1) | (k[6] >> 7));
        key[7] = (byte)(k[6] & 0x7F);

        for (int i = 0; i < 8; i++)
        {
            key[i] = (byte)((key[i] << 1) & 0xFE);
            if (BitOperations.PopCount(key[i]) % 2 == 0)
                key[i] |= 1;
        }
        return key;
    }

    // DES d'un bloc (ECB) par BouncyCastle : MS-CHAPv2 impose DES avec des clés tirées du hash NT, y compris les
    // clés « faibles ». Le DES de .NET les refuse (CryptographicException) : le 3e morceau vaut hash[14..15] + 5
    // zéros, donc clé nulle quand hash[14] = hash[15] = 0 (1 mot de passe sur 65 536 environ, connexion impossible).
    internal static byte[] DesEncryptBlock(byte[] key8, byte[] block8)
    {
        var engine = new DesEngine();
        engine.Init(true, new KeyParameter(key8));
        byte[] output = new byte[8];
        engine.ProcessBlock(block8, 0, output, 0);
        return output;
    }

    private static byte[] Md4(byte[] data)
    {
        var md4 = new MD4Digest();
        md4.BlockUpdate(data, 0, data.Length);
        byte[] hash = new byte[md4.GetDigestSize()];
        md4.DoFinal(hash, 0);
        return hash;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var result = new byte[Array.ConvertAll(parts, p => p.Length).Sum()];
        int offset = 0;
        foreach (var p in parts)
        {
            p.CopyTo(result, offset);
            offset += p.Length;
        }
        return result;
    }
}