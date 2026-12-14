using System.Text;
using FortiVpnClient.Core.Security;

namespace FortiVpnClient.Tests.Security;

// Écrit réellement dans le coffre Windows du compte courant, avec un préfixe propre aux tests,
// puis efface tout. Ne touche jamais aux entrées de l'application (préfixe « FortiVpnClient: »).
public class CredentialVaultTests
{
    private const string Prefix = "FortiVpnClient.Tests:";

    [Fact]
    public void Ecrire_lire_lister_supprimer()
    {
        string target = Prefix + Guid.NewGuid();
        byte[] secret = Encoding.UTF8.GetBytes("secret de test");
        try
        {
            CredentialVault.Write(target, "test", secret);

            Assert.Equal(secret, CredentialVault.Read(target));
            Assert.Contains(target, CredentialVault.ListTargets(Prefix));

            CredentialVault.Delete(target);
            Assert.Null(CredentialVault.Read(target));
        }
        finally
        {
            CredentialVault.Delete(target);
        }
    }

    [Fact]
    public void Entree_absente_renvoie_null() =>
        Assert.Null(CredentialVault.Read(Prefix + Guid.NewGuid()));

    [Fact]
    public void Donnee_trop_grande_refusee() =>
        Assert.Throws<ArgumentException>(() =>
            CredentialVault.Write(Prefix + Guid.NewGuid(), "test", new byte[CredentialVault.MaxBlobSize + 1]));
}
