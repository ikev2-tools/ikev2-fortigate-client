using FortiVpnClient.Core.Updates;

namespace FortiVpnClient.Tests.Updates;

// Vérification des mises à jour : analyse de la réponse GitHub et comparaison de versions (aucun accès réseau)
public class UpdateCheckerTests
{
    private const string Release = "https://github.com/ikev2-tools/ikev2-fortigate-client/releases/tag/v1.3.0";

    [Theory]
    [InlineData("v1.3.0", 1, 3, 0)]
    [InlineData("1.3.0", 1, 3, 0)]
    [InlineData("v10.20.30", 10, 20, 30)]
    public void Tag_valide(string tag, int major, int minor, int build) =>
        Assert.Equal(new Version(major, minor, build), UpdateChecker.ParseTag(tag));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("v1.3")]
    [InlineData("v1.3.0.1")]
    [InlineData("v1.3.0-beta")]
    [InlineData("V1.3.0")]
    [InlineData(" v1.3.0")]
    [InlineData("v1.3.0\n")]
    [InlineData("version 1.3.0")]
    [InlineData("v99999999999.0.0")]
    public void Tag_refuse(string? tag) => Assert.Null(UpdateChecker.ParseTag(tag));

    [Theory]
    [InlineData("1.3.0", "1.2.0", true)]
    [InlineData("1.2.1", "1.2.0", true)]
    [InlineData("2.0.0", "1.9.9", true)]
    [InlineData("1.10.0", "1.9.0", true)]
    [InlineData("1.2.0", "1.2.0", false)]
    [InlineData("1.1.9", "1.2.0", false)]
    [InlineData("1.2.0", "1.2.0.0", false)]   // 4ᵉ partie (version d'assembly) ignorée
    [InlineData("1.2.0", "1.2", false)]    // 1.2 = 1.2.0
    public void Comparaison(string latest, string current, bool newer) =>
        Assert.Equal(newer, UpdateChecker.IsNewer(Version.Parse(latest), Version.Parse(current)));

    [Fact]
    public void Reponse_github_plus_recente()
    {
        string json = $$"""
        { "tag_name": "v1.3.0", "html_url": "{{Release}}", "name": "v1.3.0",
          "published_at": "2026-12-01T10:00:00Z", "draft": false, "prerelease": false }
        """;
        var info = UpdateChecker.ParseRelease(json, new Version(1, 2, 0));
        Assert.NotNull(info);
        Assert.Equal(new Version(1, 3, 0), info!.Latest);
        Assert.Equal(Release, info.Url);
        Assert.True(info.IsNewer);
    }

    [Fact]
    public void Reponse_github_meme_version()
    {
        string json = """{ "tag_name": "v1.2.0", "html_url": "https://github.com/ikev2-tools/ikev2-fortigate-client/releases/tag/v1.2.0" }""";
        var info = UpdateChecker.ParseRelease(json, new Version(1, 2, 0));
        Assert.NotNull(info);
        Assert.False(info!.IsNewer);
    }

    [Theory]
    [InlineData("""{ "tag_name": "v1.3.0", "html_url": "https://github.com/ikev2-tools/ikev2-fortigate-client/releases/tag/v1.3.0", "draft": true }""")]
    [InlineData("""{ "tag_name": "v1.3.0", "html_url": "https://github.com/ikev2-tools/ikev2-fortigate-client/releases/tag/v1.3.0", "prerelease": true }""")]
    [InlineData("""{ "tag_name": "v1.3.0-rc1", "html_url": "https://github.com/ikev2-tools/ikev2-fortigate-client/releases/tag/v1.3.0-rc1" }""")]
    [InlineData("""{ "tag_name": "v1.3.0" }""")]
    [InlineData("""{ "tag_name": "v1.3.0", "html_url": "https://evil.example/ikev2-tools/ikev2-fortigate-client/" }""")]
    [InlineData("""{ "tag_name": "v1.3.0", "html_url": "http://github.com/ikev2-tools/ikev2-fortigate-client/releases" }""")]
    [InlineData("""{ "tag_name": "v1.3.0", "html_url": "https://github.com/ikev2-tools/ikev2-fortigate-client-evil/releases" }""")]
    [InlineData("""{ "tag_name": "v1.3.0", "html_url": "https://github.com/other/repo/releases" }""")]
    [InlineData("""{ "tag_name": 130, "html_url": "https://github.com/ikev2-tools/ikev2-fortigate-client/releases" }""")]
    [InlineData("""[ "v1.3.0" ]""")]
    [InlineData("""{ "message": "API rate limit exceeded" }""")]
    [InlineData("pas du json")]
    [InlineData("")]
    public void Reponse_inutilisable(string json) => Assert.Null(UpdateChecker.ParseRelease(json, new Version(1, 2, 0)));

    [Theory]
    [InlineData(UpdateChecker.RepoUrl + "/", true)]
    [InlineData(UpdateChecker.ReleasesUrl + "/tag/v1.3.0", true)]
    [InlineData(UpdateChecker.RepoUrl, false)]
    [InlineData("https://github.com:8443/ikev2-tools/ikev2-fortigate-client/releases", false)]
    [InlineData("https://github.com/ikev2-tools/ikev2-fortigate-client.evil.example/", false)]
    [InlineData(null, false)]
    public void Liens_autorises(string? url, bool allowed) => Assert.Equal(allowed, UpdateChecker.IsAllowedUrl(url));

    [Fact]
    public void Version_courante_sur_trois_nombres() =>
        Assert.True(UpdateChecker.CurrentVersion.Build >= 0 && UpdateChecker.CurrentVersion.Revision == -1);
}
