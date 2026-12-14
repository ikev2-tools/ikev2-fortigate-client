using System.Security.Cryptography;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Ike;

// Échange Diffie-Hellman sur la courbe P-384 (groupe IKE 20)
public sealed class IkeKeyExchange : IDisposable
{
    private readonly ECDiffieHellman _ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);

    // IKEv2 transmet X || Y, sans le préfixe 0x04 (RFC 5903)
    public byte[] PublicKeyBytes
    {
        get
        {
            ECParameters p = _ecdh.ExportParameters(false);
            return p.Q.X!.Concat(p.Q.Y!).ToArray();
        }
    }

    public byte[] ComputeSharedSecret(byte[] peerPublicKey)
    {
        if (peerPublicKey.Length != 96)
            throw new ArgumentException(Loc.T("Clé publique P-384 attendue : 96 octets.", "P-384 public key expected: 96 bytes."));

        var peerParams = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP384,
            Q = new ECPoint { X = peerPublicKey[..48], Y = peerPublicKey[48..] }
        };

        using var peer = ECDiffieHellman.Create(peerParams);
        return _ecdh.DeriveRawSecretAgreement(peer.PublicKey);
    }

    public void Dispose() => _ecdh.Dispose();
}