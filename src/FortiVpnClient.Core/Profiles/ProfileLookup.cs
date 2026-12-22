using System;
using System.Collections.Generic;
using System.Linq;

namespace FortiVpnClient.Core.Profiles;

// Recherche d'une connexion par la commande fortivpn (root : « sudo fortivpn connect <nom> », service
// systemd fortivpn@<nom>). Les connexions de l'application appartiennent chacune à un compte, et un utilisateur
// peut choisir le nom qu'il veut : root ne doit pas lancer par erreur la connexion d'un utilisateur (son serveur,
// ses réseaux) en croyant lancer la sienne.
//  1. identifiant exact (GUID) : toujours celle-là ;
//  2. par nom (sans tenir compte des majuscules) : une seule connexion partagée (sans propriétaire : créée par
//     root) parmi elles → celle-là ;
//  3. sinon plusieurs connexions de ce nom → refus, liste avec identifiants et propriétaires ;
//  4. une seule, appartenant à un utilisateur → à confirmer (interactif) ou à désigner par son identifiant.
public enum ProfileLookupOutcome { Found, NotFound, Ambiguous, OwnedByUser }

public sealed record ProfileLookupResult(ProfileLookupOutcome Outcome, VpnProfile? Profile, IReadOnlyList<VpnProfile> Matches);

public static class ProfileLookup
{
    public static ProfileLookupResult Find(IReadOnlyList<VpnProfile> all, string nameOrId)
    {
        string wanted = nameOrId.Trim();
        if (Guid.TryParse(wanted, out var id) && all.FirstOrDefault(p => p.Id == id) is { } byId)
            return new(ProfileLookupOutcome.Found, byId, new[] { byId });

        var byName = all.Where(p => string.Equals(p.Name.Trim(), wanted, StringComparison.OrdinalIgnoreCase)).ToList();
        if (byName.Count == 0) return new(ProfileLookupOutcome.NotFound, null, byName);

        // Une seule connexion partagée de ce nom : elle gagne (un utilisateur qui crée une connexion du même nom
        // ne peut ni la remplacer ni empêcher la connexion permanente de root de démarrer)
        var shared = byName.Where(p => p.Owner is null).ToList();
        if (shared.Count == 1) return new(ProfileLookupOutcome.Found, shared[0], byName);
        if (byName.Count > 1) return new(ProfileLookupOutcome.Ambiguous, null, byName);
        return new(ProfileLookupOutcome.OwnedByUser, byName[0], byName);
    }
}
