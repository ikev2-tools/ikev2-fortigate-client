using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Core.Tunnel;

// Réseaux pris par une connexion active (et l'adresse de son FortiGate, et son IP interne si connue)
public sealed record TunnelClaim(Guid ProfileId, string Name, IPAddress Server, IReadOnlyList<Ipv4Subnet> Routes,
    IPAddress? AssignedIp = null);

// Connexions actives, pour que deux VPN ne se marchent pas dessus :
//  - un réseau ne peut appartenir qu'à une seule connexion ;
//  - les routes d'une connexion ne doivent jamais capturer l'adresse d'un autre FortiGate.
// Windows : toutes les connexions vivent dans le même processus (service). Linux : une connexion par
// processus, les autres sont lues par External (fichiers d'état dans /run/fortivpnclient).
public static class TunnelRegistry
{
    private static readonly Dictionary<Guid, TunnelClaim> Local = new();

    // Verrou à tenir entre la vérification des réseaux et l'enregistrement (deux connexions lancées ensemble)
    public static object SyncRoot { get; } = new();

    // Connexions tenues par d'autres processus (Linux)
    public static Func<IEnumerable<TunnelClaim>>? External { get; set; }

    public static IReadOnlyList<TunnelClaim> Others(Guid self)
    {
        lock (SyncRoot)
        {
            var all = Local.Values.Where(c => c.ProfileId != self).ToList();
            try
            {
                if (External is not null)
                    all.AddRange(External().Where(c => c.ProfileId != self && all.All(a => a.ProfileId != c.ProfileId)));
            }
            catch (Exception) { /* état des autres processus illisible : ignoré */ }
            return all;
        }
    }

    public static void Register(TunnelClaim claim)
    {
        lock (SyncRoot) Local[claim.ProfileId] = claim;
    }

    public static void Unregister(Guid profileId)
    {
        lock (SyncRoot) Local.Remove(profileId);
    }
}
