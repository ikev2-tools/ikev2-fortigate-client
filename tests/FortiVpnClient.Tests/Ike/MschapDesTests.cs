using System.Security.Cryptography;
using System.Text;
using FortiVpnClient.Core.Ike;

namespace FortiVpnClient.Tests.Ike;

// DES de MS-CHAPv2 : BouncyCastle, sans refus des clés faibles (le DES de .NET les rejette)
public class MschapDesTests
{
    [Fact]
    public void Des_Known_Vector()
    {
        // Vecteur classique (FIPS 81 / « Now is t ») : clé 0123456789ABCDEF
        byte[] c = IkeMschapv2.DesEncryptBlock(Convert.FromHexString("0123456789ABCDEF"), Convert.FromHexString("4E6F772069732074"));
        Assert.Equal("3FA40E8A984D4815", Convert.ToHexString(c));
    }

    [Fact]
    public void Des_Accepts_The_All_Zero_Weak_Key()
    {
        // Clé nulle avec parité impaire (01 x 8) : clé faible, refusée par .NET, obligatoire pour MS-CHAPv2
        byte[] c = IkeMschapv2.DesEncryptBlock(Convert.FromHexString("0101010101010101"), new byte[8]);
        Assert.Equal("8CA64DE9C1B123A7", Convert.ToHexString(c));
    }

    [Fact]
    public void NtResponse_RFC_2759_Vector_Still_Matches()
    {
        // RFC 2759 §9.2
        byte[] nt = IkeMschapv2.NtResponse(Convert.FromHexString("5B5D7C7D7B3F2F3E3C2C602132262628"),
            Convert.FromHexString("21402324255E262A28295F2B3A337C7E"), "User", Encoding.Unicode.GetBytes("clientPass"));
        Assert.Equal("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF", Convert.ToHexString(nt));
    }

    [Fact]
    public void Password_Whose_Third_Des_Key_Is_All_Zero_Still_Works()
    {
        // Mot de passe dont le hash NT finit par 00 00 : 3e clé DES = 7 octets nuls (clé faible)
        byte[]? password = null;
        for (int i = 0; i < 4_000_000 && password is null; i++)
        {
            byte[] candidate = Encoding.Unicode.GetBytes("p" + i);
            byte[] hash = IkeMschapv2.NtPasswordHash(candidate);
            if (hash[14] == 0 && hash[15] == 0) password = candidate;
        }
        Assert.NotNull(password);

        byte[] auth = Convert.FromHexString("5B5D7C7D7B3F2F3E3C2C602132262628");
        byte[] peer = Convert.FromHexString("21402324255E262A28295F2B3A337C7E");
        byte[] nt = IkeMschapv2.NtResponse(auth, peer, "User", password!);   // levait CryptographicException avant

        byte[] challengeHash = SHA1.HashData([.. peer, .. auth, .. Encoding.ASCII.GetBytes("User")])[..8];
        Assert.Equal(IkeMschapv2.DesEncryptBlock(Convert.FromHexString("0101010101010101"), challengeHash), nt[16..24]);
    }
}
