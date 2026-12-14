using System.Security.Cryptography.X509Certificates;
using FortiVpnClient.Core.Tunnel;

namespace FortiVpnClient.Tests.Tunnel;

public class WintunLoaderTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "fvpn-wintun-" + Guid.NewGuid().ToString("N"));

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    [Fact]
    public void Shipped_Wintun_Is_Signed_By_WireGuard()
    {
        // wintun.dll est copiée à côté des binaires (référence à Core) : c'est le fichier livré
        Assert.True(File.Exists(WintunLoader.DefaultPath));
        Assert.Null(WintunLoader.Verify(WintunLoader.DefaultPath));
    }

    [Fact]
    public void Shipped_Wintun_Loads()
    {
        WintunLoader.EnsureLoaded();   // vérifiée puis chargée par chemin complet (aucun adaptateur créé)
        WintunLoader.EnsureLoaded();   // second appel : déjà chargée
    }

    [Fact]
    public void Modified_Wintun_Is_Refused()
    {
        Directory.CreateDirectory(_dir);
        string copy = Path.Combine(_dir, "wintun.dll");
        byte[] b = File.ReadAllBytes(WintunLoader.DefaultPath);
        b[b.Length / 2] ^= 0xFF;   // un octet du code modifié : la signature ne correspond plus
        File.WriteAllBytes(copy, b);
        Assert.NotNull(WintunLoader.Verify(copy));
    }

    [Fact]
    public void Unsigned_File_Is_Refused()
    {
        Directory.CreateDirectory(_dir);
        string fake = Path.Combine(_dir, "wintun.dll");
        File.WriteAllBytes(fake, new byte[] { (byte)'M', (byte)'Z', 0, 0 });
        Assert.NotNull(WintunLoader.Verify(fake));
    }

    [Theory]
    [InlineData("CN=WireGuard LLC, O=WireGuard LLC, L=Boulder, S=Colorado, C=US", true)]
    [InlineData("CN=Someone Else, O=WireGuard LLC", true)]
    [InlineData("CN=WireGuard LLC Fake, O=Evil Inc", false)]
    [InlineData("CN=Evil, O=Not WireGuard LLC", false)]
    public void Signer_Name_Must_Match_Exactly(string subject, bool expected) =>
        Assert.Equal(expected, WintunLoader.IsExpectedSigner(new X500DistinguishedName(subject)));
}
