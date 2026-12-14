namespace FortiVpnClient.Core.Security;

// Repère les signes d'une attaque pendant la session, à partir des compteurs de rejets :
//  - paquets ESP à l'intégrité (ICV) fausse : falsifiés ou forgés en route ;
//  - paquets ESP rejoués : copies de paquets déjà reçus, renvoyées par un tiers ;
//  - messages IKE chiffrés invalides : messages de contrôle usurpés.
// Sur un réseau normal ces compteurs restent à zéro (UDP et TCP ont leur propre somme de contrôle).
// Les rejets de SPI ou de format, eux, signalent plutôt une désynchronisation : ils ne sont pas comptés ici.
public sealed class AttackDetector
{
    public const int Threshold = 5;            // rejets suspects dans un même intervalle de surveillance
    public const long CooldownMs = 120_000;    // une alerte au plus toutes les 2 minutes

    private int _lastTampered, _lastReplayed, _lastForgedIke;
    private long _lastAlertTick = long.MinValue;

    public int AlertCount { get; private set; }

    public sealed record Alert(int Tampered, int Replayed, int ForgedIke);

    // Appelé à chaque intervalle avec les compteurs cumulés. Renvoie une alerte si le seuil est franchi.
    public Alert? Evaluate(int tampered, int replayed, int forgedIke, long nowTick)
    {
        var a = new Alert(tampered - _lastTampered, replayed - _lastReplayed, forgedIke - _lastForgedIke);
        _lastTampered = tampered; _lastReplayed = replayed; _lastForgedIke = forgedIke;

        if (a.Tampered + a.Replayed + a.ForgedIke < Threshold) return null;
        if (_lastAlertTick != long.MinValue && nowTick - _lastAlertTick < CooldownMs) return null;
        _lastAlertTick = nowTick;
        AlertCount++;
        return a;
    }
}
