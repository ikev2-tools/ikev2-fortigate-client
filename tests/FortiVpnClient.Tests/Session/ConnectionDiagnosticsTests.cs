using System.Net.Sockets;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Session;

namespace FortiVpnClient.Tests.Session;

public class ConnectionDiagnosticsTests
{
    private static Diagnosis Explain(ConnectStage stage, Exception ex) => ConnectionDiagnostics.Explain(stage, ex);

    [Fact]
    public void Serveur_qui_ne_repond_pas()
    {
        var d = Explain(ConnectStage.Contact, new TimeoutException("x"));
        Assert.Contains("ne répond pas", d.Cause);
        Assert.Contains("UDP 500", d.Advice);
    }

    [Fact]
    public void Silence_pendant_l_authentification_evoque_le_port_4500()
    {
        var d = Explain(ConnectStage.PskAuth, new TimeoutException("x"));
        Assert.Contains("4500", d.Advice);
    }

    [Fact]
    public void Nom_de_serveur_introuvable() =>
        Assert.Contains("introuvable", Explain(ConnectStage.Contact, new SocketException((int)SocketError.HostNotFound)).Cause);

    [Fact]
    public void Authentication_failed_pendant_la_PSK_parle_de_la_PSK() =>
        Assert.Contains("PSK", Explain(ConnectStage.PskAuth, new IkeNotifyException(24)).Advice);

    [Fact]
    public void Authentication_failed_pendant_EAP_parle_du_mot_de_passe() =>
        Assert.Contains("mot de passe", Explain(ConnectStage.UserAuth, new IkeNotifyException(24)).Cause);

    [Fact]
    public void Mot_de_passe_refuse() =>
        Assert.Contains("mot de passe", Explain(ConnectStage.UserAuth, new IkeCredentialsRejectedException("x")).Cause);

    [Fact]
    public void Serveur_non_authentifie_pendant_la_PSK_conseille_de_ressaisir_la_PSK() =>
        Assert.Contains("PSK", Explain(ConnectStage.PskAuth, new IkeServerAuthenticationException("x")).Advice);

    [Theory]
    [InlineData(14, "NO_PROPOSAL_CHOSEN")]
    [InlineData(17, "INVALID_KE_PAYLOAD")]
    [InlineData(38, "TS_UNACCEPTABLE")]
    [InlineData(36, "INTERNAL_ADDRESS_FAILURE")]
    public void Notify_connus(ushort code, string name) =>
        Assert.Contains(name, Explain(ConnectStage.Tunnel, new IkeNotifyException(code)).Cause);

    [Fact]
    public void Adaptateur_sans_droits_admin()
    {
        var d = Explain(ConnectStage.Adapter, new InvalidOperationException("Création impossible. Lance l'appli en administrateur."));
        Assert.Contains("administrateur", d.Advice);
    }

    [Fact]
    public void Diagnostic_deja_connu_conserve()
    {
        var d = Explain(ConnectStage.Tunnel, new DiagnosisException(ConnectStage.Tunnel, "cause précise", "conseil précis"));
        Assert.Equal("cause précise", d.Cause);
        Assert.Equal("conseil précis", d.Advice);
    }

    [Fact]
    public void Erreur_inconnue_garde_le_message() =>
        Assert.Contains("bizarre", Explain(ConnectStage.Tunnel, new Exception("truc bizarre.")).Cause);
}
