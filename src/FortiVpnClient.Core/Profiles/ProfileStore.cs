using FortiVpnClient.Core.Localization;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using FortiVpnClient.Core.Security;

namespace FortiVpnClient.Core.Profiles;

// Profils et secrets, tous dans le coffre (Windows : Gestionnaire d'identification ; Linux : /etc/fortivpnclient/vault).
// Une connexion = trois entrées, nommées par un GUID (aucune IP ni aucun nom de site dans les noms) :
//   FortiVpnClient:profil:<id>  profil (serveur, identifiant, sous-réseaux) en JSON
//   FortiVpnClient:psk:<id>     PSK
//   FortiVpnClient:eap:<id>     mot de passe EAP (UTF-16LE)
public static class ProfileStore
{
    private const string ProfilePrefix = "FortiVpnClient:profil:";
    private const string PskPrefix = "FortiVpnClient:psk:";
    private const string EapPrefix = "FortiVpnClient:eap:";
    private const string VaultUser = "FortiVpnClient";

    public static List<VpnProfile> LoadAll()
    {
        var profiles = new List<VpnProfile>();
        foreach (string target in CredentialVault.ListTargets(ProfilePrefix))
        {
            byte[]? json = CredentialVault.Read(target);
            if (json is null) continue;
            try
            {
                var p = JsonSerializer.Deserialize<VpnProfile>(json);
                if (p is not null) profiles.Add(p);
            }
            catch (JsonException) { /* entrée illisible : ignorée */ }
            finally
            {
                Array.Clear(json);
            }
        }
        return profiles.OrderBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    // Import : enregistre un profil SANS secrets (PSK et mot de passe saisis ensuite par l'utilisateur).
    // Renvoie les erreurs de validation (vide si enregistré). Le nom est rendu unique automatiquement.
    public static List<string> SaveMetadataOnly(VpnProfile profile)
    {
        profile.Name = profile.Name.Trim();
        profile.Server = profile.Server.Trim();
        profile.Identity = profile.Identity.Trim();
        profile.Subnets = profile.Subnets
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => Ipv4Subnet.TryParse(s, out var n, out _) ? n.ToString() : s.Trim())
            .ToList();

        // Import : l'identifiant (chiffré dans FortiClient) sera saisi à la première connexion
        var errors = profile.Validate(requireIdentity: false);
        if (errors.Count > 0)
            return errors;

        EnsureUniqueName(profile, LoadAll());

        byte[] json = JsonSerializer.SerializeToUtf8Bytes(profile);
        try { CredentialVault.Write(ProfilePrefix + profile.Id, VaultUser, json); }
        finally { Array.Clear(json); }
        return new List<string>();
    }

    // Import complet (fichier .fvpn) : enregistre le profil AVEC ses secrets, le nom étant rendu unique
    // pour ne jamais écraser une connexion existante. Renvoie les erreurs de validation (vide si enregistré).
    // Les tableaux psk / passwordUtf16 ne sont PAS effacés ici (l'appelant les possède).
    //
    // Full import (.fvpn file): saves the profile WITH its secrets, making the name unique so an existing
    // connection is never overwritten. Returns validation errors (empty if saved). The psk / passwordUtf16
    // arrays are NOT cleared here (the caller owns them).
    public static List<string> SaveWithSecrets(VpnProfile profile, byte[] psk, byte[] passwordUtf16)
    {
        profile.Name = profile.Name.Trim();
        profile.Server = profile.Server.Trim();
        profile.Identity = profile.Identity.Trim();
        profile.Subnets = profile.Subnets
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => Ipv4Subnet.TryParse(s, out var n, out _) ? n.ToString() : s.Trim())
            .ToList();

        var errors = profile.Validate(requireIdentity: false);
        if (psk.Length == 0) errors.Add(Loc.T("La PSK ne peut pas être vide.", "The PSK cannot be empty."));
        if (passwordUtf16.Length == 0) errors.Add(Loc.T("Le mot de passe ne peut pas être vide.", "The password cannot be empty."));
        if (errors.Count > 0)
            return errors;

        EnsureUniqueName(profile, LoadAll());

        byte[] json = JsonSerializer.SerializeToUtf8Bytes(profile);
        try { CredentialVault.Write(ProfilePrefix + profile.Id, VaultUser, json); }
        finally { Array.Clear(json); }
        CredentialVault.Write(PskPrefix + profile.Id, VaultUser, psk);
        CredentialVault.Write(EapPrefix + profile.Id, profile.Identity, passwordUtf16);
        return new List<string>();
    }

    // Nom déjà pris : on suffixe « (2) », « (3) »... pour ne pas écraser une connexion existante.
    private static void EnsureUniqueName(VpnProfile profile, List<VpnProfile> existing)
    {
        if (!existing.Any(p => p.Id != profile.Id && string.Equals(p.Name, profile.Name, StringComparison.CurrentCultureIgnoreCase)))
            return;
        string baseName = profile.Name;
        for (int i = 2; ; i++)
        {
            string candidate = $"{baseName} ({i})";
            if (candidate.Length <= 64 && !existing.Any(p => string.Equals(p.Name, candidate, StringComparison.CurrentCultureIgnoreCase)))
            {
                profile.Name = candidate;
                return;
            }
            if (i > existing.Count + 2) { profile.Name = $"{baseName.AsSpan(0, Math.Min(baseName.Length, 58)).ToString()} {Guid.NewGuid().ToString()[..4]}"; return; }
        }
    }

    // Enregistre le profil. psk / passwordUtf16 : null = garder le secret déjà enregistré.
    // Un nouveau profil doit avoir ses deux secrets. Les tableaux fournis ne sont pas effacés ici.
    // Serveur ou identifiant modifiés : un secret non fourni n'est PAS gardé, il est effacé (à ressaisir :
    // l'application le redemande à la connexion), et l'empreinte du FortiGate enregistrée est oubliée.
    // Renvoie true si des secrets ont été effacés pour cette raison.
    public static bool Save(VpnProfile profile, byte[]? psk, byte[]? passwordUtf16)
    {
        profile.Name = profile.Name.Trim();
        profile.Server = profile.Server.Trim();
        profile.Identity = profile.Identity.Trim();
        profile.Subnets = profile.Subnets
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => Ipv4Subnet.TryParse(s, out var n, out _) ? n.ToString() : s.Trim())
            .ToList();

        var all = LoadAll();
        var existing = all.FirstOrDefault(p => p.Id == profile.Id);
        bool retarget = existing is not null && VpnProfile.SecretsTargetChanged(existing, profile);

        var errors = profile.Validate();
        if (all.Any(p => p.Id != profile.Id && string.Equals(p.Name, profile.Name, StringComparison.CurrentCultureIgnoreCase)))
            errors.Add(Loc.T($"Un profil nommé « {profile.Name} » existe déjà.", $"A profile named \"{profile.Name}\" already exists."));
        if (psk is { Length: 0 }) errors.Add(Loc.T("La PSK ne peut pas être vide.", "The PSK cannot be empty."));
        if (passwordUtf16 is { Length: 0 }) errors.Add(Loc.T("Le mot de passe ne peut pas être vide.", "The password cannot be empty."));
        if (psk is null && !HasPsk(profile.Id)) errors.Add(Loc.T("La PSK est obligatoire.", "The PSK is required."));
        if (passwordUtf16 is null && !HasPassword(profile.Id)) errors.Add(Loc.T("Le mot de passe est obligatoire.", "The password is required."));
        if (errors.Count > 0)
            throw new ProfileValidationException(errors);

        byte[] json = JsonSerializer.SerializeToUtf8Bytes(profile);
        try
        {
            CredentialVault.Write(ProfilePrefix + profile.Id, VaultUser, json);
        }
        finally
        {
            Array.Clear(json);
        }
        bool wiped = false;
        if (psk is not null) CredentialVault.Write(PskPrefix + profile.Id, VaultUser, psk);
        else if (retarget && HasPsk(profile.Id)) { CredentialVault.Delete(PskPrefix + profile.Id); wiped = true; }
        if (passwordUtf16 is not null) CredentialVault.Write(EapPrefix + profile.Id, profile.Identity, passwordUtf16);
        else if (retarget && HasPassword(profile.Id)) { CredentialVault.Delete(EapPrefix + profile.Id); wiped = true; }

        if (retarget)
        {
            // Autre serveur : l'ancienne empreinte ne le concerne plus (la prochaine connexion réussie l'enregistrera)
            try { ServerPinStore.Machine.Forget(profile.Id); } catch (Exception) { }
        }
        return wiped;
    }

    public static void Delete(Guid id)
    {
        CredentialVault.Delete(PskPrefix + id);
        CredentialVault.Delete(EapPrefix + id);
        CredentialVault.Delete(ProfilePrefix + id);
    }

    public static bool HasPsk(Guid id) => Exists(PskPrefix + id);
    public static bool HasPassword(Guid id) => Exists(EapPrefix + id);

    // À effacer après usage
    public static byte[] LoadPsk(Guid id) =>
        CredentialVault.Read(PskPrefix + id)
        ?? throw new InvalidOperationException(Loc.T("PSK absente du coffre : modifie le profil pour la saisir.", "PSK missing from the vault: edit the profile to enter it."));

    // UTF-16LE, à effacer après usage
    public static byte[] LoadPassword(Guid id) =>
        CredentialVault.Read(EapPrefix + id)
        ?? throw new InvalidOperationException(Loc.T("Mot de passe absent du coffre : modifie le profil pour le saisir.", "Password missing from the vault: edit the profile to enter it."));

    private static bool Exists(string target) => CredentialVault.Exists(target);
}

public sealed class ProfileValidationException : Exception
{
    public IReadOnlyList<string> Errors { get; }

    public ProfileValidationException(IReadOnlyList<string> errors)
        : base(string.Join(Environment.NewLine, errors)) => Errors = errors;
}
