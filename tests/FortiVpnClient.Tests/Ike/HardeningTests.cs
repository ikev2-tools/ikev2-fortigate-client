using System.Buffers.Binary;
using System.Text;
using FortiVpnClient.Core.Ike;

namespace FortiVpnClient.Tests.Ike;

public class MschapV2VectorTests
{
    // RFC 2759, section 9.2 (vecteurs officiels)
    private static readonly byte[] AuthChallenge = Convert.FromHexString("5B5D7C7D7B3F2F3E3C2C602132262628");
    private static readonly byte[] PeerChallenge = Convert.FromHexString("21402324255E262A28295F2B3A337C7E");
    private static readonly byte[] Password = Encoding.Unicode.GetBytes("clientPass");
    private const string User = "User";

    [Fact]
    public void NT_Response_conforme_RFC_2759() =>
        Assert.Equal("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF",
            Convert.ToHexString(IkeMschapv2.NtResponse(AuthChallenge, PeerChallenge, User, Password)));

    [Fact]
    public void Preuve_S_du_serveur_acceptee()
    {
        byte[] nt = IkeMschapv2.NtResponse(AuthChallenge, PeerChallenge, User, Password);
        Assert.True(IkeMschapv2.VerifySuccess("S=407A5589115FD0D6209F510FE9C04566932CDA56 M=ok",
            Password, AuthChallenge, PeerChallenge, User, nt));
    }

    [Theory]
    [InlineData("S=407A5589115FD0D6209F510FE9C04566932CDA57")]   // un bit faux
    [InlineData("S=ZZ7A5589115FD0D6209F510FE9C04566932CDA56")]   // pas de l'hexadécimal
    [InlineData("S=407A")]                                       // trop court
    [InlineData("E=691 R=1")]                                    // pas une preuve
    public void Preuve_S_invalide_refusee(string message)
    {
        byte[] nt = IkeMschapv2.NtResponse(AuthChallenge, PeerChallenge, User, Password);
        Assert.False(IkeMschapv2.VerifySuccess(message, Password, AuthChallenge, PeerChallenge, User, nt));
    }
}

public class IkeResponseMatchingTests
{
    private const ulong Spi = 0x1122334455667788;

    private static byte[] Header(ulong spiI, byte flags, uint msgId, int extra = 0, int markerLen = 0)
    {
        var b = new byte[markerLen + IkeHeader.Size + extra];
        var h = b.AsSpan(markerLen);
        BinaryPrimitives.WriteUInt64BigEndian(h, spiI);
        h[17] = 0x20;
        h[19] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(h[20..], msgId);
        BinaryPrimitives.WriteUInt32BigEndian(h[24..], (uint)(IkeHeader.Size + extra));
        return b;
    }

    [Fact]
    public void Bonne_reponse_acceptee() =>
        Assert.True(IkeTransport.IsResponseTo(Header(Spi, IkeConstants.FlagResponse, 3, 10, 4), 4, Spi, 3));

    [Fact]
    public void Mauvais_SPI_refuse() =>
        Assert.False(IkeTransport.IsResponseTo(Header(Spi + 1, IkeConstants.FlagResponse, 3), 0, Spi, 3));

    [Fact]
    public void Requete_du_FortiGate_pas_prise_pour_une_reponse() =>
        Assert.False(IkeTransport.IsResponseTo(Header(Spi, 0, 3), 0, Spi, 3));

    [Fact]
    public void Mauvais_message_ID_refuse() =>
        Assert.False(IkeTransport.IsResponseTo(Header(Spi, IkeConstants.FlagResponse, 2), 0, Spi, 3));

    [Fact]
    public void Longueur_incoherente_refusee()
    {
        var b = Header(Spi, IkeConstants.FlagResponse, 3, 10);
        Assert.False(IkeTransport.IsResponseTo(b[..^1], 0, Spi, 3));
    }
}

public class ChildSaTransformTests
{
    // SA de réponse : proposition ESP, SPI 4 octets, transforms donnés
    private static byte[] Sa(params byte[][] transforms)
    {
        var t = transforms.SelectMany(x => x).ToArray();
        var sa = new byte[12 + t.Length];
        BinaryPrimitives.WriteUInt16BigEndian(sa.AsSpan(2), (ushort)sa.Length);
        sa[4] = 1; sa[5] = 3; sa[6] = 4; sa[7] = (byte)transforms.Length;
        t.CopyTo(sa, 12);
        return sa;
    }

    private static byte[] T(byte type, ushort id, int? keyBits = null)
    {
        var b = new byte[keyBits.HasValue ? 12 : 8];
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(2), (ushort)b.Length);
        b[4] = type;
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(6), id);
        if (keyBits.HasValue)
        {
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(8), 0x800E);
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(10), (ushort)keyBits.Value);
        }
        return b;
    }

    [Fact]
    public void Choix_attendu_accepte() =>
        IkeChildSa.CheckChosenTransforms(Sa(T(1, 12, 256), T(3, 12), T(5, 0)));

    [Fact]
    public void AES_128_refuse() =>
        Assert.Throws<InvalidDataException>(() => IkeChildSa.CheckChosenTransforms(Sa(T(1, 12, 128), T(3, 12))));

    [Fact]
    public void Groupe_DH_inattendu_refuse() =>
        Assert.Throws<InvalidDataException>(() => IkeChildSa.CheckChosenTransforms(Sa(T(1, 12, 256), T(3, 12), T(4, 20))));

    [Fact]
    public void ESN_active_refuse() =>
        Assert.Throws<InvalidDataException>(() => IkeChildSa.CheckChosenTransforms(Sa(T(1, 12, 256), T(3, 12), T(5, 1))));

    [Fact]
    public void Integrite_absente_refusee() =>
        Assert.Throws<InvalidDataException>(() => IkeChildSa.CheckChosenTransforms(Sa(T(1, 12, 256))));
}
