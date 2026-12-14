using System.Security.Cryptography;
using FortiVpnClient.Core.Localization;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using BcBigInteger = Org.BouncyCastle.Math.BigInteger;

namespace FortiVpnClient.Core.Ike;

// Échange Diffie-Hellman IKEv2 pour le groupe choisi :
// - ECP 19/20/21 (P-256/384/521, RFC 5903) : API .NET, valeur publique X || Y sans préfixe 0x04
// - MODP 14 à 18 (RFC 3526) : BouncyCastle, valeur publique sur la taille du module
// - Curve25519 / Curve448 (31/32, RFC 8031) : BouncyCastle
public sealed class IkeKeyExchange : IDisposable
{
    public DhGroup Group { get; }
    public byte[] PublicKeyBytes { get; }

    private readonly ECDiffieHellman? _ecdh;
    private readonly ECCurve _curve;
    private readonly AsymmetricCipherKeyPair? _modp;
    private readonly DHParameters? _modpParams;
    private readonly X25519PrivateKeyParameters? _x25519;
    private readonly X448PrivateKeyParameters? _x448;

    public IkeKeyExchange() : this(DhGroup.Ecp384) { }

    public IkeKeyExchange(DhGroup group)
    {
        Group = group;
        int len = CryptoAlgorithms.KePublicLength(group);
        switch (group)
        {
            case DhGroup.Ecp256 or DhGroup.Ecp384 or DhGroup.Ecp521:
                _curve = group switch
                {
                    DhGroup.Ecp256 => ECCurve.NamedCurves.nistP256,
                    DhGroup.Ecp384 => ECCurve.NamedCurves.nistP384,
                    _ => ECCurve.NamedCurves.nistP521,
                };
                _ecdh = ECDiffieHellman.Create(_curve);
                ECParameters p = _ecdh.ExportParameters(false);
                PublicKeyBytes = Concat(PadLeft(p.Q.X!, len / 2), PadLeft(p.Q.Y!, len / 2));
                break;

            case DhGroup.Curve25519:
                _x25519 = new X25519PrivateKeyParameters(new SecureRandom());
                PublicKeyBytes = _x25519.GeneratePublicKey().GetEncoded();
                break;

            case DhGroup.Curve448:
                _x448 = new X448PrivateKeyParameters(new SecureRandom());
                PublicKeyBytes = _x448.GeneratePublicKey().GetEncoded();
                break;

            default:
                var std = group switch
                {
                    DhGroup.Modp2048 => DHStandardGroups.rfc3526_2048,
                    DhGroup.Modp3072 => DHStandardGroups.rfc3526_3072,
                    DhGroup.Modp4096 => DHStandardGroups.rfc3526_4096,
                    DhGroup.Modp6144 => DHStandardGroups.rfc3526_6144,
                    DhGroup.Modp8192 => DHStandardGroups.rfc3526_8192,
                    _ => throw new ArgumentOutOfRangeException(nameof(group)),
                };
                // Exposant privé de 512 bits : plus du double de la sécurité du plus grand groupe (RFC 3526 §8),
                // et calcul rapide même en MODP-8192
                _modpParams = new DHParameters(std.P, std.G, null, 512);
                var gen = new DHKeyPairGenerator();
                gen.Init(new DHKeyGenerationParameters(new SecureRandom(), _modpParams));
                _modp = gen.GenerateKeyPair();
                PublicKeyBytes = ToFixed(((DHPublicKeyParameters)_modp.Public).Y, len);
                break;
        }
    }

    // Secret partagé g^ir (RFC 7296 §2.14) : MODP sur la taille du module, ECP = abscisse X (RFC 5903),
    // Curve25519/448 = sortie de X25519/X448 (RFC 8031, résultat nul refusé)
    public byte[] ComputeSharedSecret(byte[] peerPublicKey)
    {
        int len = CryptoAlgorithms.KePublicLength(Group);
        if (peerPublicKey.Length != len)
            throw new ArgumentException(Loc.T($"Clé publique {CryptoAlgorithms.Name(Group)} attendue : {len} octets.",
                                              $"{CryptoAlgorithms.Name(Group)} public key expected: {len} bytes."));
        try
        {
            if (_ecdh is not null)
            {
                var peerParams = new ECParameters
                {
                    Curve = _curve,
                    Q = new ECPoint { X = peerPublicKey[..(len / 2)], Y = peerPublicKey[(len / 2)..] }
                };
                peerParams.Validate();
                using var peer = ECDiffieHellman.Create(peerParams);   // point hors courbe : exception
                return _ecdh.DeriveRawSecretAgreement(peer.PublicKey);
            }
            if (_x25519 is not null)
            {
                var agree = new X25519Agreement();
                agree.Init(_x25519);
                var secret = new byte[agree.AgreementSize];
                agree.CalculateAgreement(new X25519PublicKeyParameters(peerPublicKey, 0), secret, 0);
                return secret;
            }
            if (_x448 is not null)
            {
                var agree = new X448Agreement();
                agree.Init(_x448);
                var secret = new byte[agree.AgreementSize];
                agree.CalculateAgreement(new X448PublicKeyParameters(peerPublicKey, 0), secret, 0);
                return secret;
            }

            // MODP : 1 < y < p-1 (sinon secret trivial)
            var y = new BcBigInteger(1, peerPublicKey);
            var pMinus1 = _modpParams!.P.Subtract(BcBigInteger.One);
            if (y.CompareTo(BcBigInteger.One) <= 0 || y.CompareTo(pMinus1) >= 0)
                throw new CryptographicException("y");
            var dh = new DHBasicAgreement();
            dh.Init(_modp!.Private);
            var z = dh.CalculateAgreement(new DHPublicKeyParameters(y, _modpParams));
            return ToFixed(z, len);
        }
        catch (Exception ex) when (ex is not ArgumentException)
        {
            throw new CryptographicException(Loc.T("Clé Diffie-Hellman du FortiGate invalide.", "Invalid FortiGate Diffie-Hellman key."), ex);
        }
    }

    public void Dispose() => _ecdh?.Dispose();

    private static byte[] ToFixed(BcBigInteger v, int len)
    {
        byte[] b = v.ToByteArrayUnsigned();
        if (b.Length > len) throw new CryptographicException("DH value too large");
        return PadLeft(b, len);
    }

    private static byte[] PadLeft(byte[] b, int len)
    {
        if (b.Length == len) return b;
        var r = new byte[len];
        b.CopyTo(r, len - b.Length);
        return r;
    }

    private static byte[] Concat(byte[] a, byte[] b)
    {
        var r = new byte[a.Length + b.Length];
        a.CopyTo(r, 0);
        b.CopyTo(r, a.Length);
        return r;
    }
}
