using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Profiles;

// « sudo fortivpn connect <nom> » / fortivpn@<nom> : root ne prend jamais par erreur la connexion d'un utilisateur
public class ProfileLookupTests
{
    private static VpnProfile P(string name, string? owner) => new() { Name = name, Server = "192.0.2.1", Identity = "u", Owner = owner };

    [Fact]
    public void Identifiant_exact_toujours_prioritaire()
    {
        var root = P("Bureau", null);
        var trap = P(root.Id.ToString(), "uid:1000");   // un utilisateur nomme sa connexion comme l'identifiant d'une autre
        var r = ProfileLookup.Find(new[] { trap, root }, root.Id.ToString().ToUpperInvariant());
        Assert.Equal(ProfileLookupOutcome.Found, r.Outcome);
        Assert.Same(root, r.Profile);
    }

    [Fact]
    public void Connexion_partagee_prise_par_son_nom()
    {
        var root = P("Bureau", null);
        var r = ProfileLookup.Find(new[] { root, P("Autre", "uid:1000") }, "bureau");
        Assert.Equal(ProfileLookupOutcome.Found, r.Outcome);
        Assert.Same(root, r.Profile);
    }

    [Fact]
    public void Connexion_partagee_preferee_a_celle_d_un_utilisateur_du_meme_nom()
    {
        var root = P("Bureau", null);
        var r = ProfileLookup.Find(new[] { P("BUREAU", "uid:1000"), root }, "Bureau");
        Assert.Equal(ProfileLookupOutcome.Found, r.Outcome);
        Assert.Same(root, r.Profile);
    }

    [Fact]
    public void Connexion_d_un_utilisateur_a_confirmer()
    {
        var mine = P("Maison", "uid:1000");
        var r = ProfileLookup.Find(new[] { mine }, "Maison");
        Assert.Equal(ProfileLookupOutcome.OwnedByUser, r.Outcome);
        Assert.Same(mine, r.Profile);
    }

    [Fact]
    public void Plusieurs_connexions_du_meme_nom_refusees()
    {
        var a = P("Site", "uid:1000");
        var b = P("site", "uid:1001");
        var r = ProfileLookup.Find(new[] { a, b }, "SITE");
        Assert.Equal(ProfileLookupOutcome.Ambiguous, r.Outcome);
        Assert.Null(r.Profile);
        Assert.Equal(2, r.Matches.Count);

        var r2 = ProfileLookup.Find(new[] { P("Site", null), P("Site", null) }, "Site");   // deux partagées
        Assert.Equal(ProfileLookupOutcome.Ambiguous, r2.Outcome);
    }

    [Fact]
    public void Introuvable() =>
        Assert.Equal(ProfileLookupOutcome.NotFound, ProfileLookup.Find(new[] { P("A", null) }, "B").Outcome);
}
