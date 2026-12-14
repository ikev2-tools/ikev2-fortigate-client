using FortiVpnClient.Core.Security;

namespace FortiVpnClient.Tests.Security;

// Coffre Linux (fichiers) : testé ici dans un dossier temporaire. Les droits 700/600 ne sont vérifiables que sous Linux.
public class FileVaultTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "fvc-vault-" + Guid.NewGuid().ToString("N"));
    private FileVault Vault => new(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    [Fact]
    public void Write_Read_List_Delete()
    {
        string target = "FortiVpnClient:psk:" + Guid.NewGuid();
        byte[] secret = { 1, 2, 3, 250 };

        Vault.Write(target, secret);
        Assert.True(Vault.Exists(target));
        Assert.Equal(secret, Vault.Read(target));
        Assert.Equal(new[] { target }, Vault.ListTargets("FortiVpnClient:psk:"));
        Assert.Empty(Vault.ListTargets("FortiVpnClient:eap:"));

        Vault.Write(target, new byte[] { 9 });   // remplacement
        Assert.Equal(new byte[] { 9 }, Vault.Read(target));

        Vault.Delete(target);
        Assert.False(Vault.Exists(target));
        Assert.Null(Vault.Read(target));
        Assert.Empty(Directory.GetFiles(_dir));   // aucun fichier temporaire oublié
    }

    [Fact]
    public void Missing_ReturnsNull_AndDeleteIsHarmless()
    {
        Assert.Null(Vault.Read("FortiVpnClient:psk:absent"));
        Vault.Delete("FortiVpnClient:psk:absent");
        Assert.Empty(Vault.ListTargets("FortiVpnClient:"));
    }

    [Theory]
    [InlineData("../../etc/passwd")]
    [InlineData("a/b")]
    [InlineData("a\\b")]
    public void Target_CannotEscapeTheVault(string target)
    {
        // Les séparateurs sont encodés : le fichier reste dans le coffre
        string path = Vault.PathFor(target);
        Assert.Equal(Path.GetFullPath(_dir), Path.GetDirectoryName(Path.GetFullPath(path)));
        string name = Path.GetFileName(path);
        Assert.DoesNotContain('/', name);
        Assert.DoesNotContain('\\', name);
        Assert.EndsWith(".secret", name);   // jamais « . » ni « .. » seuls
    }

    [Theory]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("")]
    public void Target_DotsOrEmpty_Rejected(string target) =>
        Assert.Throws<ArgumentException>(() => Vault.PathFor(target));

    [Fact]
    public void TooLarge_Rejected() =>
        Assert.Throws<ArgumentException>(() => Vault.Write("x", new byte[CredentialVault.MaxBlobSize + 1]));
}
