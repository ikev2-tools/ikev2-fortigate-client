using System.Security.Cryptography;
using System.Text;

namespace FortiVpnClient.Core.Updates;

// Résultat de la vérification d'une signature de mise à jour
public enum SignatureCheck
{
    Valid,
    Malformed,     // fichier de signature mal formé, trop gros, encodage invalide
    UnknownKey,    // signée par une clé qui n'est pas dans TrustedKeys
    Invalid        // signature fausse : contenu modifié ou mauvaise clé
}

// Signature des publications : SHA256SUMS.txt est signé (ECDSA P-256, SHA-256) avec une clé privée hors ligne,
// gardée uniquement sur le poste du mainteneur (tools/ReleaseSigner). La clé publique est intégrée ici : un compte
// GitHub compromis peut remplacer les fichiers d'une publication, mais pas produire une signature valide.
//
// Format de SHA256SUMS.txt.sig (ASCII, ≤ 4 Ko, fin de ligne LF ou CRLF) :
//   fvpn-sig v1 key=<16 hex : 8 premiers octets du SHA-256 de la clé publique SPKI>
//   <base64 de la signature ECDSA au format DER (RFC 3279), sur les octets exacts de SHA256SUMS.txt>
// Le format DER permet une vérification manuelle avec openssl (voir README).
//
// Ce fichier est aussi compilé dans tools/ReleaseSigner (vérification avant publication) : aucune dépendance
// au reste de Core.
public static class UpdateSignature
{
    public const string FileName = "SHA256SUMS.txt.sig";
    public const int MaxFileBytes = 4096;
    public const string HeaderPrefix = "fvpn-sig v1 key=";
    private const int KeyIdHexLength = 16;
    private const int MinDerSignatureBytes = 8;
    private const int MaxDerSignatureBytes = 72;   // P-256 : SEQUENCE { INTEGER r, INTEGER s } ≤ 72 octets

    // Clés publiques de confiance (SubjectPublicKeyInfo DER en base64). Plusieurs clés possibles pour un
    // changement de clé : ajouter la nouvelle, publier, puis retirer l'ancienne une fois toutes les versions à jour.
    public static readonly IReadOnlyList<string> TrustedKeys = new[]
    {
        // Clé de signature des publications, identifiant 2ab96daf56dd1923 (créée le 2026-12-22)
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETu20J7DV8+lc0k5LpHER5omSQ4Bixv1aqC1Rtf0HWoCjF4F16Z7spVa4fr03DwhdmCHK8pNRLyBlnBA5zP6vWA==",
    };

    // Identifiant court d'une clé publique : 8 premiers octets du SHA-256 de son SPKI, en hexadécimal minuscule
    public static string KeyId(byte[] subjectPublicKeyInfo) =>
        Convert.ToHexString(SHA256.HashData(subjectPublicKeyInfo), 0, KeyIdHexLength / 2).ToLowerInvariant();

    // Contenu du fichier .sig pour une signature DER
    public static string Format(string keyId, byte[] derSignature) =>
        HeaderPrefix + keyId + "\n" + Convert.ToBase64String(derSignature) + "\n";

    // Vérifie la signature de « signedData » (octets exacts de SHA256SUMS.txt) avec les clés de confiance
    public static SignatureCheck Verify(byte[] signedData, byte[] signatureFile) =>
        Verify(signedData, signatureFile, TrustedKeys);

    internal static SignatureCheck Verify(byte[] signedData, byte[] signatureFile, IReadOnlyList<string> trustedKeys)
    {
        ArgumentNullException.ThrowIfNull(signedData);
        if (signatureFile is null || !TryParse(signatureFile, out string keyId, out byte[] der))
            return SignatureCheck.Malformed;

        foreach (string encoded in trustedKeys)
        {
            byte[] spki;
            try { spki = Convert.FromBase64String(encoded); }
            catch (FormatException) { continue; }
            if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(KeyId(spki)), Encoding.ASCII.GetBytes(keyId)))
                continue;

            try
            {
                using var ecdsa = ECDsa.Create();
                ecdsa.ImportSubjectPublicKeyInfo(spki, out int read);
                if (read != spki.Length || ecdsa.KeySize != 256) return SignatureCheck.Invalid;
                return ecdsa.VerifyData(signedData, der, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
                    ? SignatureCheck.Valid
                    : SignatureCheck.Invalid;
            }
            catch (CryptographicException) { return SignatureCheck.Invalid; }
        }
        return SignatureCheck.UnknownKey;
    }

    // Analyse stricte : ASCII, deux lignes exactement (LF ou CRLF, la dernière fin de ligne est facultative),
    // en-tête exact, identifiant hexadécimal minuscule, base64 canonique, taille de signature plausible
    internal static bool TryParse(byte[] file, out string keyId, out byte[] derSignature)
    {
        keyId = "";
        derSignature = Array.Empty<byte>();
        if (file.Length == 0 || file.Length > MaxFileBytes) return false;
        foreach (byte b in file)
            if (b is not ((>= 0x20 and <= 0x7E) or (byte)'\n' or (byte)'\r')) return false;

        string text = Encoding.ASCII.GetString(file);
        if (text.EndsWith("\r\n", StringComparison.Ordinal)) text = text[..^2];
        else if (text.EndsWith('\n')) text = text[..^1];
        string[] lines = text.Split('\n');
        if (lines.Length != 2) return false;
        for (int i = 0; i < lines.Length; i++)
        {
            if (lines[i].EndsWith('\r')) lines[i] = lines[i][..^1];
            if (lines[i].Contains('\r')) return false;
        }

        string header = lines[0];
        if (!header.StartsWith(HeaderPrefix, StringComparison.Ordinal)) return false;
        string id = header[HeaderPrefix.Length..];
        if (id.Length != KeyIdHexLength || !id.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'))) return false;

        string b64 = lines[1];
        if (b64.Length == 0 || b64.Length % 4 != 0) return false;
        int pad = b64.EndsWith("==", StringComparison.Ordinal) ? 2 : b64.EndsWith('=') ? 1 : 0;
        for (int i = 0; i < b64.Length - pad; i++)
        {
            char c = b64[i];
            if (c is not ((>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '+' or '/')) return false;
        }
        byte[] der;
        try { der = Convert.FromBase64String(b64); }
        catch (FormatException) { return false; }
        if (der.Length < MinDerSignatureBytes || der.Length > MaxDerSignatureBytes) return false;
        if (Convert.ToBase64String(der) != b64) return false;   // encodage canonique uniquement

        keyId = id;
        derSignature = der;
        return true;
    }
}
