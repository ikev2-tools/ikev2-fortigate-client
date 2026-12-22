namespace FortiVpnClient.Core.Session;

// Message ID des requêtes IKE envoyées PAR le FortiGate pendant la session (DPD, Delete, CREATE_CHILD_SA),
// fenêtre de 1 (RFC 7296 §2.3) :
//  - numéro attendu : requête nouvelle, à traiter (puis Completed avec la réponse envoyée) ;
//  - numéro précédent : retransmission (notre réponse s'est perdue) : on renvoie la même réponse sans retraiter ;
//  - tout autre numéro : rejeu d'un ancien message authentique, ou désordre : ignoré.
// Le FortiGate n'envoie aucune requête pendant l'authentification ; ses requêtes commencent normalement à 0.
// Par tolérance, la première requête authentifiée (ICV valide) de la session fixe le point de départ : aucun
// message authentique n'existe encore dans cette IKE SA, il n'y a donc rien à rejouer.
internal sealed class PeerMessageWindow
{
    public enum Verdict { New, Retransmit, Drop }

    private uint? _expected;
    private bool _hasPrevious;

    public uint Expected => _expected ?? 0;

    // Dernière réponse envoyée (null : requête sans réponse)
    public byte[]? LastReply { get; private set; }

    // Seule une requête nouvelle prouve que le FortiGate est là : une retransmission ou un ancien numéro peut être
    // un message authentique rejoué par un tiers (il ne doit pas maintenir en vie une session dont le pair a disparu)
    public static bool ProvesLiveness(Verdict verdict) => verdict == Verdict.New;

    public Verdict Classify(uint msgId)
    {
        if (_expected is null)
        {
            _expected = msgId;
            return Verdict.New;
        }
        if (msgId == _expected)
            return Verdict.New;
        if (_hasPrevious && msgId == unchecked(_expected.Value - 1))
            return Verdict.Retransmit;
        return Verdict.Drop;
    }

    // Requête attendue traitée : la suivante est attendue, la réponse est gardée pour une retransmission
    public void Completed(byte[]? reply)
    {
        LastReply = reply;
        _expected = unchecked(Expected + 1);
        _hasPrevious = true;
    }
}
