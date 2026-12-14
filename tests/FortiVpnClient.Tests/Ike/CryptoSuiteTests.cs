using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using FortiVpnClient.Core.Esp;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Profiles;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace FortiVpnClient.Tests.Ike;

// Algorithmes au choix (Phase 1 / Phase 2) : DH, dérivation, payload SK, ESP, propositions
public class CryptoSuiteTests
{
    public static IEnumerable<object[]> AllGroups() => CryptoAlgorithms.Groups.Select(g => new object[] { g });

    public static IEnumerable<object[]> AllSuites() =>
        from e in CryptoAlgorithms.Encryptions
        from h in CryptoAlgorithms.Hashes
        select new object[] { e, h };

    // ---------- Diffie-Hellman ----------

    [Theory]
    [MemberData(nameof(AllGroups))]
    public void Both_Sides_Compute_The_Same_Secret(DhGroup group)
    {
        using var a = new IkeKeyExchange(group);
        using var b = new IkeKeyExchange(group);
        Assert.Equal(CryptoAlgorithms.KePublicLength(group), a.PublicKeyBytes.Length);

        byte[] s1 = a.ComputeSharedSecret(b.PublicKeyBytes);
        byte[] s2 = b.ComputeSharedSecret(a.PublicKeyBytes);
        Assert.Equal(s1, s2);
        Assert.Contains(s1, x => x != 0);
    }

    [Theory]
    [MemberData(nameof(AllGroups))]
    public void Wrong_Length_Peer_Key_Is_Rejected(DhGroup group)
    {
        using var a = new IkeKeyExchange(group);
        Assert.Throws<ArgumentException>(() => a.ComputeSharedSecret(new byte[CryptoAlgorithms.KePublicLength(group) - 1]));
    }

    [Theory]
    [InlineData(DhGroup.Modp2048)]
    [InlineData(DhGroup.Modp3072)]
    [InlineData(DhGroup.Ecp256)]
    [InlineData(DhGroup.Ecp384)]
    [InlineData(DhGroup.Curve25519)]
    [InlineData(DhGroup.Curve448)]
    public void Degenerate_Peer_Keys_Are_Rejected(DhGroup group)
    {
        using var a = new IkeKeyExchange(group);
        int len = CryptoAlgorithms.KePublicLength(group);
        byte[] zero = new byte[len];
        byte[] one = new byte[len]; one[^1] = 1;
        // Tout à zéro : y = 0 (MODP), point hors courbe (ECP), point d'ordre faible (Curve25519/448)
        Assert.Throws<CryptographicException>(() => a.ComputeSharedSecret(zero));
        if (group is DhGroup.Modp2048 or DhGroup.Modp3072 or DhGroup.Ecp256 or DhGroup.Ecp384)
            Assert.Throws<CryptographicException>(() => a.ComputeSharedSecret(one));
    }

    [Fact]
    public void Modp_P_Minus_One_Is_Rejected()
    {
        using var a = new IkeKeyExchange(DhGroup.Modp2048);
        byte[] pMinus1 = Org.BouncyCastle.Crypto.Agreement.DHStandardGroups.rfc3526_2048.P
            .Subtract(Org.BouncyCastle.Math.BigInteger.One).ToByteArrayUnsigned();
        Assert.Throws<CryptographicException>(() => a.ComputeSharedSecret(pMinus1));
    }

    // ---------- Dérivation ----------

    [Fact]
    public void Default_Suite_Keeps_The_Previous_Key_Sizes()
    {
        var k = Derive(IkeSuite.Default);
        Assert.All(new[] { k.SkD, k.SkAi, k.SkAr, k.SkEi, k.SkEr, k.SkPi, k.SkPr }, x => Assert.Equal(32, x.Length));
        Assert.Equal(IkeSuite.Default with { Group = DhGroup.Ecp521 }, new VpnProfile().GetIkeSuite());   // nouvelle connexion : DH 21
        Assert.Equal(EspSuite.Default, new VpnProfile().GetEspSuite());
    }

    [Fact]
    public void Default_Suite_Derivation_Matches_The_Previous_Formula()
    {
        // Avant : SKEYSEED = HMAC-SHA256(Ni|Nr, g^ir), prf+ HMAC-SHA256, 7 clés de 32 octets
        byte[] shared = Enumerable.Range(0, 96).Select(i => (byte)i).ToArray();
        byte[] ni = Enumerable.Repeat((byte)1, 32).ToArray(), nr = Enumerable.Repeat((byte)2, 32).ToArray();
        var k = IkeKeyDerivation.Derive(shared, ni, nr, 1, 2, IkeSuite.Default);

        byte[] skeyseed = HMACSHA256.HashData(ni.Concat(nr).ToArray(), shared);
        byte[] seed = ni.Concat(nr).Concat(new byte[] { 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2 }).ToArray();
        var keymat = new List<byte>();
        byte[] t = Array.Empty<byte>();
        for (byte c = 1; keymat.Count < 224; c++)
        {
            t = HMACSHA256.HashData(skeyseed, t.Concat(seed).Append(c).ToArray());
            keymat.AddRange(t);
        }
        Assert.Equal(keymat.Take(32), k.SkD);
        Assert.Equal(keymat.Skip(96).Take(32), k.SkEi);
        Assert.Equal(keymat.Skip(192).Take(32), k.SkPr);
    }

    [Theory]
    [InlineData(EncryptionAlgorithm.Aes128Gcm, IntegrityAlgorithm.Sha384, 48, 0, 20)]
    [InlineData(EncryptionAlgorithm.Aes256Gcm, IntegrityAlgorithm.Sha512, 64, 0, 36)]
    [InlineData(EncryptionAlgorithm.Aes192Cbc, IntegrityAlgorithm.Sha1, 20, 20, 24)]
    [InlineData(EncryptionAlgorithm.Aes128Cbc, IntegrityAlgorithm.Sha384, 48, 48, 16)]
    public void Key_Sizes_Follow_The_Suite(EncryptionAlgorithm e, IntegrityAlgorithm h, int prf, int integ, int enc)
    {
        var k = Derive(new IkeSuite(e, h, DhGroup.Ecp384));
        Assert.Equal(prf, k.SkD.Length);
        Assert.Equal(prf, k.SkPi.Length);
        Assert.Equal(integ, k.SkAi.Length);
        Assert.Equal(enc, k.SkEi.Length);
    }

    [Theory]
    [InlineData(IntegrityAlgorithm.Sha1, 12)]
    [InlineData(IntegrityAlgorithm.Sha256, 16)]
    [InlineData(IntegrityAlgorithm.Sha384, 24)]
    [InlineData(IntegrityAlgorithm.Sha512, 32)]
    public void Icv_Is_Truncated_As_In_Rfc_4868(IntegrityAlgorithm h, int len) =>
        Assert.Equal(len, CryptoAlgorithms.Icv(h, new byte[20], new byte[10]).Length);

    // ---------- Payload SK ----------

    [Theory]
    [MemberData(nameof(AllSuites))]
    public void Sk_Message_Round_Trips_And_Detects_Tampering(EncryptionAlgorithm e, IntegrityAlgorithm h)
    {
        var keys = Derive(new IkeSuite(e, h, DhGroup.Ecp384));
        var peerView = keys with { SkAr = keys.SkAi, SkEr = keys.SkEi };   // ce que le pair voit de nos messages

        byte[] inner = IkePayloads.Chain((PayloadType.Notify, new byte[] { 0, 0, 0x40, 0x01, 9, 9, 9 }));
        byte[] msg = IkeLogin.BuildSkMessage(1, 2, keys, IkeConstants.ExchangeIkeAuth, IkeConstants.FlagInitiator, 3,
            PayloadType.Notify, inner);

        Assert.True(IkeLogin.IsAuthentic(msg, peerView));
        var parsed = Assert.Single(IkeLogin.DecryptInner(msg, peerView));
        Assert.Equal(PayloadType.Notify, parsed.Type);
        Assert.Equal(new byte[] { 0, 0, 0x40, 0x01, 9, 9, 9 }, parsed.Body);

        foreach (int pos in new[] { 5, 20, IkeHeader.Size + 2, IkeHeader.Size + 6, msg.Length / 2, msg.Length - 1 })
        {
            var bad = (byte[])msg.Clone();
            bad[pos] ^= 0x01;
            Assert.False(IkeLogin.IsAuthentic(bad, peerView));
        }
        Assert.False(IkeLogin.IsAuthentic(msg, keys));   // mauvaise direction
    }

    [Fact]
    public void Ike_Gcm_Matches_An_Independent_Implementation()
    {
        // RFC 5282 : nonce = sel (4 derniers octets de SK_e) | IV (8), AAD = en-tête IKE + en-tête du payload SK
        var keys = Derive(new IkeSuite(EncryptionAlgorithm.Aes256Gcm, IntegrityAlgorithm.Sha256, DhGroup.Ecp384));
        byte[] inner = IkePayloads.Chain((PayloadType.Notify, new byte[] { 0, 0, 0x40, 0x01 }));
        byte[] msg = IkeLogin.BuildSkMessage(1, 2, keys, IkeConstants.ExchangeIkeAuth, IkeConstants.FlagInitiator, 3,
            PayloadType.Notify, inner);

        int ivOff = IkeHeader.Size + 4;
        byte[] plain = BcGcmDecrypt(keys.SkEi, msg[ivOff..(ivOff + 8)], msg[(ivOff + 8)..], msg[..ivOff]);
        Assert.Equal(inner.Append((byte)0).ToArray(), plain);   // padding nul : seul l'octet Pad Length
    }

    // ---------- Propositions ----------

    [Theory]
    [MemberData(nameof(AllSuites))]
    public void Our_Ike_Proposal_Is_Accepted_Back(EncryptionAlgorithm e, IntegrityAlgorithm h)
    {
        var suite = new IkeSuite(e, h, DhGroup.Modp3072);
        var transforms = IkeParser.ParseFirstProposal(IkePayloads.BuildSaInitBody(suite));
        IkeParser.CheckAgainstOurProposal(transforms, suite);
        Assert.Equal(CryptoAlgorithms.IsAead(e), transforms.All(t => t.Type != 3));
        Assert.Contains(transforms, t => t.Type == 4 && t.Id == 15);
    }

    [Fact]
    public void Different_Ike_Choice_Is_Refused()
    {
        var ours = new IkeSuite(EncryptionAlgorithm.Aes256Cbc, IntegrityAlgorithm.Sha256, DhGroup.Ecp384);
        foreach (var other in new[]
        {
            ours with { Group = DhGroup.Ecp256 },
            ours with { Hash = IntegrityAlgorithm.Sha384 },
            ours with { Encryption = EncryptionAlgorithm.Aes128Cbc },
            ours with { Encryption = EncryptionAlgorithm.Aes256Gcm },
        })
        {
            var transforms = IkeParser.ParseFirstProposal(IkePayloads.BuildSaInitBody(other));
            Assert.Throws<InvalidDataException>(() => IkeParser.CheckAgainstOurProposal(transforms, ours));
        }
    }

    [Theory]
    [MemberData(nameof(AllSuites))]
    public void Our_Child_Proposal_Is_Accepted_Back(EncryptionAlgorithm e, IntegrityAlgorithm h)
    {
        var suite = new EspSuite(e, h);
        IkeChildSa.CheckChosenTransforms(IkePayloads.BuildChildSaBody(new byte[] { 1, 2, 3, 4 }, suite), suite);
    }

    [Fact]
    public void Gcm_Child_Sa_With_An_Integrity_Transform_Is_Refused()
    {
        var gcm = new EspSuite(EncryptionAlgorithm.Aes256Gcm, IntegrityAlgorithm.Sha256);
        byte[] cbc = IkePayloads.BuildChildSaBody(new byte[] { 1, 2, 3, 4 }, EspSuite.Default);
        Assert.Throws<InvalidDataException>(() => IkeChildSa.CheckChosenTransforms(cbc, gcm));
        byte[] gcmSa = IkePayloads.BuildChildSaBody(new byte[] { 1, 2, 3, 4 }, gcm);
        Assert.Throws<InvalidDataException>(() => IkeChildSa.CheckChosenTransforms(gcmSa, EspSuite.Default));
    }

    // ---------- ESP ----------

    [Theory]
    [MemberData(nameof(AllSuites))]
    public void Esp_Round_Trips_For_Every_Suite(EncryptionAlgorithm e, IntegrityAlgorithm h)
    {
        var (us, peer) = EspPair(new EspSuite(e, h));
        foreach (int len in new[] { 20, 21, 22, 23, 60, 1400 })
        {
            byte[] ip = RandomNumberGenerator.GetBytes(len);
            byte[] pkt = us.Encrypt(ip);
            Assert.Equal(ip, peer.Decrypt(pkt));
            var bad = (byte[])pkt.Clone();
            bad[^5] ^= 1;
            Assert.Null(peer.Decrypt(bad));
        }
        Assert.Equal(6, peer.RejectedIcv);
    }

    [Fact]
    public void Esp_Gcm_Matches_An_Independent_Implementation()
    {
        // RFC 4106 : IV de 8 octets, AAD = SPI | Seq, nonce = sel | IV, tag de 16 octets, alignement sur 4
        var (us, _) = EspPair(new EspSuite(EncryptionAlgorithm.Aes128Gcm, IntegrityAlgorithm.Sha256), out byte[] encOut);
        byte[] ip = RandomNumberGenerator.GetBytes(41);
        byte[] pkt = us.Encrypt(ip);

        Assert.Equal(1u, BinaryPrimitives.ReadUInt32BigEndian(pkt.AsSpan(4)));
        byte[] plain = BcGcmDecrypt(encOut, pkt[8..16], pkt[16..], pkt[..8]);
        Assert.Equal(0, plain.Length % 4);
        Assert.Equal(ip, plain[..41]);
        Assert.Equal(4, plain[^1]);              // Next Header : IPv4
        Assert.Equal(plain.Length - 43, plain[^2]);
    }

    // ---------- Profil ----------

    [Fact]
    public void Old_Profile_Json_Gets_The_Previous_Algorithms()
    {
        var p = JsonSerializer.Deserialize<VpnProfile>("""{"Name":"x","Server":"192.0.2.1","Identity":"u"}""")!;
        Assert.Equal(IkeSuite.Default, p.GetIkeSuite());
        Assert.Equal(EspSuite.Default, p.GetEspSuite());
    }

    [Fact]
    public void Algorithms_Survive_Store_Serialization_And_Copy()
    {
        var p = new VpnProfile
        {
            Name = "x", Server = "192.0.2.1", Identity = "u",
            IkeEncryption = EncryptionAlgorithm.Aes128Gcm, IkeHash = IntegrityAlgorithm.Sha384, DhGroup = DhGroup.Modp3072,
            EspEncryption = EncryptionAlgorithm.Aes256Gcm, EspIntegrity = IntegrityAlgorithm.Sha512,
        };
        var back = JsonSerializer.Deserialize<VpnProfile>(JsonSerializer.Serialize(p))!;
        Assert.Equal(p.GetIkeSuite(), back.GetIkeSuite());
        Assert.Equal(p.GetEspSuite(), back.GetEspSuite());
        Assert.Equal(p.GetIkeSuite(), p.CopyWithoutOwner().GetIkeSuite());
        Assert.Equal(p.GetEspSuite(), p.CopyWithoutOwner().GetEspSuite());
        Assert.Empty(p.Validate());
    }

    [Fact]
    public void Unknown_Algorithm_Value_Is_Invalid()
    {
        var p = new VpnProfile { Name = "x", Server = "192.0.2.1", Identity = "u", DhGroup = (DhGroup)5 };
        Assert.NotEmpty(p.Validate());
    }

    // ---------- Outils ----------

    private static IkeKeyMaterial Derive(IkeSuite suite) =>
        IkeKeyDerivation.Derive(RandomNumberGenerator.GetBytes(48), RandomNumberGenerator.GetBytes(32),
            RandomNumberGenerator.GetBytes(32), 0x1111, 0x2222, suite);

    private static (EspSession Us, EspSession Peer) EspPair(EspSuite suite) => EspPair(suite, out _);

    private static (EspSession Us, EspSession Peer) EspPair(EspSuite suite, out byte[] encOut)
    {
        int enc = CryptoAlgorithms.EncrKeyMaterialLength(suite.Encryption);
        int integ = CryptoAlgorithms.IsAead(suite.Encryption) ? 0 : CryptoAlgorithms.HashLength(suite.Integrity);
        byte[] eIR = RandomNumberGenerator.GetBytes(enc), aIR = RandomNumberGenerator.GetBytes(integ);
        byte[] eRI = RandomNumberGenerator.GetBytes(enc), aRI = RandomNumberGenerator.GetBytes(integ);
        encOut = eIR;
        var us = new EspSession(new ChildSaKeys(eIR, aIR, eRI, aRI, 0x11111111, 0x22222222) { Suite = suite });
        var peer = new EspSession(new ChildSaKeys(eRI, aRI, eIR, aIR, 0x22222222, 0x11111111) { Suite = suite });
        return (us, peer);
    }

    // AES-GCM de BouncyCastle (implémentation indépendante de celle de .NET), tag de 128 bits en fin de données
    private static byte[] BcGcmDecrypt(byte[] keyMaterial, byte[] iv, byte[] cipherAndTag, byte[] aad)
    {
        byte[] nonce = keyMaterial[^4..].Concat(iv).ToArray();
        var gcm = new GcmBlockCipher(new AesEngine());
        gcm.Init(false, new AeadParameters(new KeyParameter(keyMaterial[..^4]), 128, nonce, aad));
        var output = new byte[gcm.GetOutputSize(cipherAndTag.Length)];
        int n = gcm.ProcessBytes(cipherAndTag, 0, cipherAndTag.Length, output, 0);
        n += gcm.DoFinal(output, n);
        return output[..n];
    }
}
