using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Session;

namespace FortiVpnClient.Tests.Localization;

// La langue est globale : ces tests ne tournent pas en parallèle des autres (collection dédiée)
[CollectionDefinition("Langue", DisableParallelization = true)]
public class LanguageCollection { }

[Collection("Langue")]
public class LocalizationTests
{
    [Fact]
    public void Diagnostic_en_anglais_puis_retour_en_francais()
    {
        try
        {
            Loc.Language = UiLanguage.En;
            var d = ConnectionDiagnostics.Explain(ConnectStage.Contact, new TimeoutException());
            Assert.Contains("does not respond", d.Cause);
            Assert.Equal("Reaching the server", d.StageLabel);
            Assert.Contains("The name is required.", new VpnProfile().Validate());
        }
        finally
        {
            Loc.Language = UiLanguage.Fr;
        }
        Assert.Contains("ne répond pas", ConnectionDiagnostics.Explain(ConnectStage.Contact, new TimeoutException()).Cause);
    }

    [Theory]
    [InlineData("en", UiLanguage.En)]
    [InlineData("EN", UiLanguage.En)]
    [InlineData("fr", UiLanguage.Fr)]
    [InlineData(null, UiLanguage.Fr)]
    [InlineData("de", UiLanguage.Fr)]
    public void Code_de_langue(string? code, UiLanguage expected) => Assert.Equal(expected, Loc.Parse(code));
}
