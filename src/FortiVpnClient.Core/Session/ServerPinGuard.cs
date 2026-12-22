using System;
using System.Net;
using System.Threading.Tasks;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Security;

namespace FortiVpnClient.Core.Session;

// Vérification de l'empreinte du FortiGate AVANT l'envoi de la réponse MSCHAPv2 (dérivée du mot de passe,
// attaquable hors ligne). Point de passage unique pour la vraie connexion (VpnSession) et pour le « Test IKE »
// (IkeTunnelTest) : tout chemin qui envoie le mot de passe doit passer par SendPasswordAsync.
//  - NoPin : premier contact (ou serveur modifié dans le profil) : rien à comparer, on continue ;
//  - Match : même FortiGate que d'habitude ;
//  - Changed, ou empreintes illisibles / modifiées : échec « fermé », le mot de passe n'est PAS envoyé.
// L'enregistrement d'une nouvelle empreinte n'est PAS fait ici : seule une connexion complète (preuve S= du
// serveur puis AUTH final) le fait (VpnSession). Le test ne l'enregistre jamais.
public static class ServerPinGuard
{
    // Empreinte observée : adresse réellement jointe et identité IDr annoncée (couverte par l'AUTH PSK)
    public static ServerPin Observe(string server, IPAddress peer, byte[]? responderId) =>
        new(server, peer.ToString(), ServerPinStore.DescribeIdentity(responderId), DateTime.UtcNow);

    // Vérifie l'empreinte, puis seulement si elle n'est pas refusée, appelle sendPassword (l'échange EAP-MSCHAPv2).
    // onBlocked : appelé avant la levée de l'erreur quand la connexion est bloquée (ex. pour proposer « Faire
    // confiance au nouveau serveur »).
    public static async Task<(T Result, PinCheck Pin)> SendPasswordAsync<T>(
        ServerPinStore store, Guid profileId, ServerPin observed, ConnectStage stage, Action<string> log,
        Func<Task<T>> sendPassword, Action? onBlocked = null)
    {
        var pin = Check(store, profileId, observed, stage, log, onBlocked);
        return (await sendPassword(), pin);
    }

    // Lève DiagnosisException si le serveur n'est pas celui d'habitude ou si les empreintes ne peuvent pas être lues
    public static PinCheck Check(ServerPinStore store, Guid profileId, ServerPin observed, ConnectStage stage,
        Action<string> log, Action? onBlocked = null)
    {
        PinCheck result;
        ServerPin? known;
        try
        {
            (result, known) = store.Check(profileId, observed);
        }
        catch (Exception ex) when (ex is System.IO.IOException or UnauthorizedAccessException)
        {
            // Empreintes présentes mais illisibles, abîmées ou modifiables par un autre compte : on ne peut plus
            // savoir si c'est le FortiGate habituel. Échec « fermé » : on bloque avant l'envoi du mot de passe.
            onBlocked?.Invoke();
            log(Loc.T($"🛡 Empreintes des FortiGate connus non vérifiables : {ex.Message}. Connexion bloquée avant l'envoi du mot de passe",
                      $"🛡 Known FortiGate fingerprints cannot be checked: {ex.Message}. Connection blocked before sending the password"));
            throw new DiagnosisException(stage,
                Loc.T("les empreintes des FortiGate connus sont illisibles ou ont été modifiées",
                      "the known FortiGate fingerprints are unreadable or were tampered with"),
                Loc.T("Ton mot de passe n'a pas été envoyé. Si tu n'as rien modifié toi-même, préviens l'administrateur. " +
                      "« Faire confiance au nouveau serveur » remet les empreintes à zéro : la prochaine connexion réussie enregistrera le serveur joint.",
                      "Your password was not sent. If you did not change anything yourself, tell the administrator. " +
                      "\"Trust the new server\" resets the fingerprints: the next successful connection will save the server reached."));
        }
        if (result != PinCheck.Changed) return result;

        onBlocked?.Invoke();
        bool addressChanged = known!.Address != observed.Address, identityChanged = known.Identity != observed.Identity;
        string what = (addressChanged, identityChanged) switch
        {
            (true, true) => Loc.T("son adresse et son identité ont changé", "its address and identity changed"),
            (true, false) => Loc.T("son adresse a changé", "its address changed"),
            _ => Loc.T("l'identité qu'il annonce a changé", "the identity it announces changed")
        };
        log(Loc.T($"🛡 Ce n'est pas le FortiGate habituel ({what}) : connexion bloquée avant l'envoi du mot de passe",
                  $"🛡 This is not the usual FortiGate ({what}): connection blocked before sending the password"));
        throw new DiagnosisException(stage,
            Loc.T($"ce n'est peut-être pas ton FortiGate : {what} depuis la première connexion du {known.FirstSeenUtc.ToLocalTime():dd/MM/yyyy}",
                  $"this may not be your FortiGate: {what} since the first connection on {known.FirstSeenUtc.ToLocalTime():yyyy-MM-dd}"),
            Loc.T("Ton mot de passe n'a pas été envoyé. Sur un Wi-Fi public, d'hôtel ou inconnu, c'est peut-être une interception : ne continue pas. " +
                  "Si l'administrateur a changé le FortiGate ou son adresse, clique sur « Faire confiance au nouveau serveur ».",
                  "Your password was not sent. On a public, hotel or unknown Wi-Fi this may be an interception: do not continue. " +
                  "If the administrator changed the FortiGate or its address, click \"Trust the new server\"."));
    }
}
