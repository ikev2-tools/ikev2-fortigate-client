using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Profiles;

// Export / import au format maison « .fvpn » (chiffré par mot de passe). Aucune donnée réelle :
// serveur de documentation (RFC 5737), secrets factices.
public class ProfileExchangeTests
{
    private static ExchangeItem Sample(string name = "Site A", string server = "192.0.2.1") => new()
    {
        Profile = new VpnProfile
        {
            Name = name,
            Server = server,
            Identity = "alice",
            Transport = VpnTransport.Tcp,
            TcpPort = 10443,
            Subnets = { "10.0.0.0/24", "10.1.0.0/16" }
        },
        Psk = Encoding.UTF8.GetBytes("shared-secret"),
        PasswordUtf16 = Encoding.Unicode.GetBytes("p@ssw0rd")
    };

    [Fact]
    public void RoundTrip_Preserves_Profile_And_Secrets()
    {
        byte[] file = ProfileExchange.Export(new[] { Sample() }, "voyage-en-train-1234");
        var items = ProfileExchange.Import(file, "voyage-en-train-1234");

        var it = Assert.Single(items);
        Assert.Equal("Site A", it.Profile.Name);
        Assert.Equal("192.0.2.1", it.Profile.Server);
        Assert.Equal("alice", it.Profile.Identity);
        Assert.Equal(VpnTransport.Tcp, it.Profile.Transport);
        Assert.Equal(10443, it.Profile.TcpPort);
        Assert.Equal(new[] { "10.0.0.0/24", "10.1.0.0/16" }, it.Profile.Subnets);
        Assert.Equal("shared-secret", Encoding.UTF8.GetString(it.Psk));
        Assert.Equal("p@ssw0rd", Encoding.Unicode.GetString(it.PasswordUtf16));
    }

    [Fact]
    public void Import_Assigns_New_Id()
    {
        var src = Sample();
        byte[] file = ProfileExchange.Export(new[] { src }, "pw-correct-horse-battery");
        var it = Assert.Single(ProfileExchange.Import(file, "pw-correct-horse-battery"));
        Assert.NotEqual(src.Profile.Id, it.Profile.Id);
    }

    [Fact]
    public void Wrong_Password_Is_Rejected()
    {
        byte[] file = ProfileExchange.Export(new[] { Sample() }, "le-bon-mot-de-passe");
        Assert.Throws<InvalidOperationException>(() => ProfileExchange.Import(file, "le-mauvais"));
    }

    [Fact]
    public void Tampered_File_Is_Rejected()
    {
        byte[] file = ProfileExchange.Export(new[] { Sample() }, "secret99-mais-plus-long");
        file[^1] ^= 0xFF;   // un octet modifié (données ou tag d'authentification)
        Assert.Throws<InvalidOperationException>(() => ProfileExchange.Import(file, "secret99-mais-plus-long"));
    }

    [Fact]
    public void Tampered_Header_Is_Rejected()
    {
        byte[] file = ProfileExchange.Export(new[] { Sample() }, "secret99-mais-plus-long");
        file[7] ^= 0xFF;   // un octet du sel (dans l'en-tête, utilisé comme données associées)
        Assert.Throws<InvalidOperationException>(() => ProfileExchange.Import(file, "secret99-mais-plus-long"));
    }

    [Fact]
    public void Not_An_Fvpn_File_Is_Rejected()
    {
        Assert.Throws<FormatException>(() => ProfileExchange.Import(Encoding.UTF8.GetBytes("pas un fichier fvpn du tout"), "x"));
    }

    [Fact]
    public void Multiple_Connections_RoundTrip()
    {
        byte[] file = ProfileExchange.Export(new[] { Sample("A", "192.0.2.1"), Sample("B", "198.51.100.2") }, "lot-complet-de-connexions");
        var items = ProfileExchange.Import(file, "lot-complet-de-connexions");
        Assert.Equal(2, items.Count);
        Assert.Equal(new[] { "A", "B" }, items.Select(i => i.Profile.Name).ToArray());
    }

    [Fact]
    public void Export_Without_Password_Is_Rejected()
    {
        Assert.Throws<ArgumentException>(() => ProfileExchange.Export(new[] { Sample() }, ""));
    }

    // ---------------------------------------------------------------- mot de passe de protection

    [Theory]
    [InlineData("court")]
    [InlineData("onze-carac.")]            // 11 caractères
    [InlineData("aaaaaaaaaaaaaaaaaaaa")]   // un seul caractère répété
    public void Weak_Passphrase_Is_Rejected_On_Export(string passphrase)
    {
        Assert.NotNull(ProfileExchange.PassphraseProblem(passphrase));
        Assert.Throws<ArgumentException>(() => ProfileExchange.Export(new[] { Sample() }, passphrase));
    }

    [Fact]
    public void Twelve_Characters_Are_Enough()
    {
        Assert.Equal(12, ProfileExchange.MinPassphraseLength);
        Assert.Null(ProfileExchange.PassphraseProblem("douze-carac!"));
        byte[] file = ProfileExchange.Export(new[] { Sample() }, "douze-carac!");
        Assert.Single(ProfileExchange.Import(file, "douze-carac!"));
    }

    // Un ancien fichier, protégé par un mot de passe court (règle d'avant), s'importe toujours
    [Fact]
    public void Old_File_With_Short_Passphrase_Still_Imports()
    {
        byte[] file = BuildV1File("abc123", 600_000);
        var it = Assert.Single(ProfileExchange.Import(file, "abc123"));
        Assert.Equal("Ancien", it.Profile.Name);
        Assert.Equal("shared-secret", Encoding.UTF8.GetString(it.Psk));
    }

    // Nombre d'itérations autre que celui écrit par la version 1 : refusé (message générique)
    [Theory]
    [InlineData(10_000)]
    [InlineData(599_999)]
    [InlineData(600_001)]
    public void Unexpected_Iteration_Count_Is_Rejected(int iterations)
    {
        byte[] file = BuildV1File("abc123", iterations, deriveWith: Math.Min(iterations, 10_000));
        Assert.Throws<InvalidOperationException>(() => ProfileExchange.Import(file, "abc123"));
    }

    [Fact]
    public void Owner_Is_Neither_Exported_Nor_Imported()
    {
        var item = Sample();
        item.Profile.Owner = "uid:1000";
        byte[] file = ProfileExchange.Export(new[] { item }, "voyage-en-train-1234");
        Assert.Equal("uid:1000", item.Profile.Owner);   // l'original n'est pas modifié
        Assert.Null(Assert.Single(ProfileExchange.Import(file, "voyage-en-train-1234")).Profile.Owner);

        // Fichier fabriqué avec un propriétaire : ignoré à l'import
        byte[] forged = BuildV1File("abc123", 600_000, owner: "uid:0");
        Assert.Null(Assert.Single(ProfileExchange.Import(forged, "abc123")).Profile.Owner);
    }

    // Fichier version 1 construit à la main (format documenté dans ProfileExchange), sans la règle de mot de passe.
    // deriveWith : itérations réellement utilisées pour la clé (test rapide d'un en-tête modifié).
    private static byte[] BuildV1File(string passphrase, int iterations, int? deriveWith = null, string? owner = null)
    {
        string ownerJson = owner is null ? "" : $",\"Owner\":\"{owner}\"";
        string json = "{\"Version\":1,\"Connections\":[{\"Profile\":{\"Name\":\"Ancien\",\"Server\":\"192.0.2.9\",\"Identity\":\"alice\"" + ownerJson + "},"
                    + "\"Psk\":\"" + Convert.ToBase64String(Encoding.UTF8.GetBytes("shared-secret")) + "\","
                    + "\"PasswordUtf16\":\"" + Convert.ToBase64String(Encoding.Unicode.GetBytes("p@ss")) + "\"}]}";
        byte[] plaintext = Encoding.UTF8.GetBytes(json);
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] key = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(passphrase), salt, deriveWith ?? iterations, HashAlgorithmName.SHA256, 32);

        const int headerSize = 6 + 1 + 16 + 4 + 12;
        byte[] file = new byte[headerSize + plaintext.Length + 16];
        "FVPNBK"u8.CopyTo(file);
        file[6] = 1;
        salt.CopyTo(file, 7);
        BinaryPrimitives.WriteInt32BigEndian(file.AsSpan(23), iterations);
        nonce.CopyTo(file, 27);
        using var gcm = new AesGcm(key, 16);
        gcm.Encrypt(nonce, plaintext, file.AsSpan(headerSize, plaintext.Length), file.AsSpan(headerSize + plaintext.Length, 16), file.AsSpan(0, headerSize));
        return file;
    }
}