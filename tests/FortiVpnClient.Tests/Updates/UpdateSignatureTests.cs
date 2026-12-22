using System.Security.Cryptography;
using System.Text;
using FortiVpnClient.Core.Updates;

namespace FortiVpnClient.Tests.Updates;

// Signature des publications (SHA256SUMS.txt.sig) : format strict, clé de confiance, contenu modifié, refus sans signature
public class UpdateSignatureTests : IDisposable
{
    private const string Download = "https://github.com/ikev2-tools/ikev2-fortigate-client/releases/download/";
    private const string ReleaseUrl = "https://github.com/ikev2-tools/ikev2-fortigate-client/releases/tag/v1.4.0";

    private static readonly byte[] Sums = Encoding.ASCII.GetBytes(
        new string('a', 64) + "  FortiVpnClient-1.4.0-windows-portable.zip\r\n" + new string('b', 64) + "  SHA256SUMS.txt\r\n");

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public void Dispose()
    {
        _key.Dispose();
        _otherKey.Dispose();
    }

    private static string PublicKey(ECDsa k) => Convert.ToBase64String(k.ExportSubjectPublicKeyInfo());

    private string[] Trusted => new[] { PublicKey(_key) };

    private static byte[] SignFile(ECDsa k, byte[] data)
    {
        byte[] der = k.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        return Encoding.ASCII.GetBytes(UpdateSignature.Format(UpdateSignature.KeyId(k.ExportSubjectPublicKeyInfo()), der));
    }

    // ------------------------------------------------------------------ vérification

    [Fact]
    public void Signature_valide_acceptee()
    {
        Assert.Equal(SignatureCheck.Valid, UpdateSignature.Verify(Sums, SignFile(_key, Sums), Trusted));
        // Plusieurs clés de confiance (changement de clé) : la bonne est choisie par son identifiant
        Assert.Equal(SignatureCheck.Valid, UpdateSignature.Verify(Sums, SignFile(_key, Sums), new[] { PublicKey(_otherKey), PublicKey(_key) }));
    }

    [Fact]
    public void Fin_de_ligne_CRLF_et_sans_fin_de_ligne_acceptees()
    {
        string text = Encoding.ASCII.GetString(SignFile(_key, Sums));
        Assert.Equal(SignatureCheck.Valid, UpdateSignature.Verify(Sums, Encoding.ASCII.GetBytes(text.Replace("\n", "\r\n")), Trusted));
        Assert.Equal(SignatureCheck.Valid, UpdateSignature.Verify(Sums, Encoding.ASCII.GetBytes(text.TrimEnd('\n')), Trusted));
    }

    [Fact]
    public void Empreintes_modifiees_refusees()
    {
        byte[] sig = SignFile(_key, Sums);
        byte[] tampered = (byte[])Sums.Clone();
        tampered[0] = (byte)'c';
        Assert.Equal(SignatureCheck.Invalid, UpdateSignature.Verify(tampered, sig, Trusted));
        Assert.Equal(SignatureCheck.Invalid, UpdateSignature.Verify(Sums.Concat(new[] { (byte)'\n' }).ToArray(), sig, Trusted));
    }

    [Fact]
    public void Clé_inconnue_refusee()
    {
        Assert.Equal(SignatureCheck.UnknownKey, UpdateSignature.Verify(Sums, SignFile(_otherKey, Sums), Trusted));
        Assert.Equal(SignatureCheck.UnknownKey, UpdateSignature.Verify(Sums, SignFile(_key, Sums), Array.Empty<string>()));
    }

    [Fact]
    public void Identifiant_d_une_clé_de_confiance_mais_signature_d_une_autre_refusee()
    {
        // En-tête annonçant la clé de confiance, signature faite avec une autre clé
        byte[] der = _otherKey.SignData(Sums, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        byte[] sig = Encoding.ASCII.GetBytes(UpdateSignature.Format(UpdateSignature.KeyId(_key.ExportSubjectPublicKeyInfo()), der));
        Assert.Equal(SignatureCheck.Invalid, UpdateSignature.Verify(Sums, sig, Trusted));
    }

    [Fact]
    public void Signature_tronquee_refusee()
    {
        string text = Encoding.ASCII.GetString(SignFile(_key, Sums)).TrimEnd('\n');
        string truncated = text[..^8];
        truncated += new string('=', (4 - truncated.Split('\n')[1].Length % 4) % 4);
        Assert.NotEqual(SignatureCheck.Valid, UpdateSignature.Verify(Sums, Encoding.ASCII.GetBytes(truncated), Trusted));
        Assert.Equal(SignatureCheck.Malformed, UpdateSignature.Verify(Sums, Encoding.ASCII.GetBytes(text.Split('\n')[0]), Trusted));
    }

    [Theory]
    [InlineData("")]
    [InlineData("garbage")]
    [InlineData("fvpn-sig v1 key=0123456789abcdef\n")]
    [InlineData("fvpn-sig v1 key=0123456789abcdef\nnot base64!\n")]
    [InlineData("fvpn-sig v1 key=0123456789ABCDEF\nMEUCIQDzAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")]   // majuscules
    [InlineData("fvpn-sig v2 key=0123456789abcdef\nMEUCIQDzAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")]   // version
    [InlineData("fvpn-sig v1 key=0123456789abcdef\nMEUC IQ==\n")]                     // espace dans le base64
    [InlineData("fvpn-sig v1 key=0123456789abcdef\nAAAA\n")]                          // signature trop courte
    [InlineData("fvpn-sig v1 key=0123456789abcdef\nMEUCIQ==\nextra\n")]               // ligne en trop
    [InlineData("fvpn-sig v1 key=0123456789abcdef\n\nMEUCIQ==\n")]
    [InlineData(" fvpn-sig v1 key=0123456789abcdef\nMEUCIQ==\n")]
    public void Fichier_de_signature_mal_forme_refuse(string content) =>
        Assert.Equal(SignatureCheck.Malformed, UpdateSignature.Verify(Sums, Encoding.ASCII.GetBytes(content), Trusted));

    [Fact]
    public void Signature_trop_grosse_ou_binaire_refusee()
    {
        string valid = Encoding.ASCII.GetString(SignFile(_key, Sums));
        // Taille plafonnée, même avec une signature valide au début
        Assert.Equal(SignatureCheck.Malformed, UpdateSignature.Verify(Sums, Encoding.ASCII.GetBytes(valid + new string(' ', UpdateSignature.MaxFileBytes)), Trusted));
        // Octets non ASCII
        byte[] binary = SignFile(_key, Sums);
        binary[^2] = 0xC3;
        Assert.Equal(SignatureCheck.Malformed, UpdateSignature.Verify(Sums, binary, Trusted));
    }

    [Fact]
    public void Base64_non_canonique_refuse()
    {
        // Même octets, mais bits de remplissage non nuls dans le second : seul l'encodage canonique est lu
        Assert.Equal(SignatureCheck.UnknownKey, UpdateSignature.Verify(Sums, Encoding.ASCII.GetBytes("fvpn-sig v1 key=0123456789abcdef\nMAYCAQECAQE=\n"), Trusted));
        Assert.Equal(SignatureCheck.Malformed, UpdateSignature.Verify(Sums, Encoding.ASCII.GetBytes("fvpn-sig v1 key=0123456789abcdef\nMAYCAQECAQF=\n"), Trusted));
    }

    [Fact]
    public void Clé_intégrée_valide()
    {
        // La clé de confiance livrée est une clé P-256 lisible
        Assert.NotEmpty(UpdateSignature.TrustedKeys);
        foreach (string k in UpdateSignature.TrustedKeys)
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(k), out _);
            Assert.Equal(256, ecdsa.KeySize);
        }
        // Une signature d'une clé jetable n'est jamais acceptée par les clés intégrées
        Assert.Equal(SignatureCheck.UnknownKey, UpdateSignature.Verify(Sums, SignFile(_key, Sums)));
    }

    // ------------------------------------------------------------------ mise à jour

    [Fact]
    public void Installeur_accepte_signature_valide()
    {
        UpdateInstaller.VerifySumsSignature(Sums, SignFile(_key, Sums), ReleaseUrl, Trusted);
    }

    [Fact]
    public void Installeur_refuse_signature_invalide_ou_absente()
    {
        byte[] tampered = (byte[])Sums.Clone();
        tampered[1] = (byte)'f';
        var ex = Assert.Throws<UpdateInstallException>(() => UpdateInstaller.VerifySumsSignature(tampered, SignFile(_key, Sums), ReleaseUrl, Trusted));
        Assert.Contains(ReleaseUrl, ex.Message);
        Assert.Throws<UpdateInstallException>(() => UpdateInstaller.VerifySumsSignature(Sums, Array.Empty<byte>(), ReleaseUrl, Trusted));
        Assert.Throws<UpdateInstallException>(() => UpdateInstaller.VerifySumsSignature(Sums, SignFile(_otherKey, Sums), ReleaseUrl, Trusted));
        // Clés intégrées : une clé jetable n'est jamais acceptée
        Assert.Throws<UpdateInstallException>(() => UpdateInstaller.VerifySumsSignature(Sums, SignFile(_key, Sums), ReleaseUrl));
    }

    private static string Asset(string name, string? url = null, long size = 1000) =>
        $$"""{ "name": "{{name}}", "browser_download_url": "{{url ?? Download + "v1.4.0/" + name}}", "size": {{size}} }""";

    private static UpdateInfo Release(params string[] assets) => UpdateChecker.ParseRelease($$"""
        { "tag_name": "v1.4.0", "html_url": "{{ReleaseUrl}}", "assets": [ {{string.Join(",", assets)}} ] }
        """, new Version(1, 3, 0))!;

    [Fact]
    public void Publication_sans_signature_non_selectionnee()
    {
        string zip = Asset("FortiVpnClient-1.4.0-windows-portable.zip"), sums = Asset("SHA256SUMS.txt", size: 600);
        Assert.Null(UpdateInstaller.SelectAssets(Release(zip, sums)));
        Assert.Null(UpdateInstaller.SelectAssets(Release(zip, sums, Asset("SHA256SUMS.txt.sig", size: 5000))));           // trop gros
        Assert.Null(UpdateInstaller.SelectAssets(Release(zip, sums, Asset("SHA256SUMS.txt.sig", "https://evil.example/v1.4.0/SHA256SUMS.txt.sig", 120))));
        Assert.Null(UpdateInstaller.SelectAssets(Release(zip, sums, Asset("SHA256SUMS.txt.sig", size: 120), Asset("SHA256SUMS.txt.sig", size: 120))));
        Assert.NotNull(UpdateInstaller.SelectAssets(Release(zip, sums, Asset("SHA256SUMS.txt.sig", size: 120))));
    }

    [Theory]
    [InlineData(UpdatePackage.Portable)]
    [InlineData(UpdatePackage.Installer)]
    public async Task Preparation_refusee_sans_signature(UpdatePackage kind)
    {
        // Publication non signée : refus avant tout téléchargement, message explicite avec la page de la publication
        var info = Release(Asset("FortiVpnClient-1.4.0-windows-portable.zip"), Asset("FortiVpnClient-1.4.0-windows-installer.zip"),
            Asset("SHA256SUMS.txt", size: 600));
        var ex = await Assert.ThrowsAsync<UpdateInstallException>(() => UpdateInstaller.PrepareAsync(info, null, CancellationToken.None, kind));
        Assert.Contains(UpdateSignature.FileName, ex.Message);
        Assert.Contains(ReleaseUrl, ex.Message);
    }
}
