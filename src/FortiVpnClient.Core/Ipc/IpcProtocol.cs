using System;
using System.Collections.Generic;
using System.Buffers.Binary;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Ipc;

// Protocole entre l'application (sans droits admin) et le service Windows (compte Système).
// Transport : pipe nommé local. Chaque message = longueur (4 octets, little-endian) + JSON UTF-8.
public static class IpcProtocol
{
    // v2 : plusieurs connexions simultanées (une appli et un service de versions différentes ne se parlent pas)
    public const string PipeName = "FortiVpnClient.Service.v2";
    public const int MaxMessageBytes = 64 * 1024;

    private static readonly JsonSerializerOptions Json = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    // Écrit un message. Le tampon sérialisé (qui peut contenir des secrets en base64) est effacé ensuite.
    public static async Task WriteAsync<T>(Stream stream, T message, CancellationToken ct = default)
    {
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(message, Json);
        byte[] frame = new byte[4 + body.Length];
        try
        {
            if (body.Length > MaxMessageBytes)
                throw new InvalidDataException(Loc.T("Message trop grand.", "Message too large."));
            BinaryPrimitives.WriteInt32LittleEndian(frame, body.Length);
            body.CopyTo(frame, 4);
            await stream.WriteAsync(frame, ct);
            await stream.FlushAsync(ct);
        }
        finally
        {
            Array.Clear(body);
            Array.Clear(frame);
        }
    }

    // Taille du message une fois sérialisé (à comparer à MaxMessageBytes avant l'envoi). Le tampon est effacé.
    internal static int MeasureBytes<T>(T message)
    {
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(message, Json);
        try { return body.Length; }
        finally { Array.Clear(body); }
    }

    // Lit un message. null = l'autre côté a fermé proprement. Taille bornée : un client ne peut pas
    // faire allouer une mémoire arbitraire au service.
    public static async Task<T?> ReadAsync<T>(Stream stream, CancellationToken ct = default) where T : class
    {
        byte[] header = new byte[4];
        if (!await ReadExactlyOrEndAsync(stream, header, ct))
            return null;

        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > MaxMessageBytes)
            throw new InvalidDataException(Loc.T($"Taille de message invalide : {length}.", $"Invalid message size: {length}."));

        byte[] body = new byte[length];
        try
        {
            if (!await ReadExactlyOrEndAsync(stream, body, ct))
                throw new EndOfStreamException(Loc.T("Message tronqué.", "Truncated message."));
            return JsonSerializer.Deserialize<T>(body, Json)
                   ?? throw new InvalidDataException(Loc.T("Message vide.", "Empty message."));
        }
        finally
        {
            Array.Clear(body);   // peut contenir des secrets en base64
        }
    }

    private static async Task<bool> ReadExactlyOrEndAsync(Stream s, byte[] buffer, CancellationToken ct)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int n = await s.ReadAsync(buffer.AsMemory(read), ct);
            if (n == 0)
            {
                if (read == 0) return false;
                throw new EndOfStreamException(Loc.T("Connexion fermée au milieu d'un message.", "Connection closed in the middle of a message."));
            }
            read += n;
        }
        return true;
    }
}

// ListProfiles, SaveProfile, DeleteProfile : service Linux seulement (les connexions sont dans son coffre root).
// Sous Windows, l'application garde les connexions dans le coffre de l'utilisateur et envoie les secrets.
// ExportProfile / ImportBundle : service Linux seulement (export/import du format maison .fvpn, qui
// contient les secrets — gardés par le service). Sous Windows l'application s'en charge elle-même.
// InstallUpdate / CancelUpdate : service Windows installé seulement (mise à jour par le service, voir InstalledUpdate).
// Aucun paramètre : le service relit lui-même la dernière publication (jamais une version ni un lien venus de l'application).
public enum IpcCommand { Status, Connect, Disconnect, DisconnectAll, TestIke, TestTun, ListProfiles, SaveProfile, DeleteProfile, ImportProfile, ExportProfile, ImportBundle, TrustServer, InstallUpdate, CancelUpdate }

// Application -> service
public sealed class IpcRequest
{
    public IpcCommand Command { get; set; }
    public string? Language { get; set; }     // « fr » ou « en » : langue des messages renvoyés par le service
    public VpnProfile? Profile { get; set; }  // Connect, TestIke
    public Guid? ProfileId { get; set; }      // Disconnect, DeleteProfile ; Connect/TestIke sous Linux (coffre du service)
    public Guid? RequestId { get; set; }      // renvoyé dans la réponse (SaveProfile, DeleteProfile)
    public byte[]? Psk { get; set; }              // base64 dans le JSON ; effacé après usage
    public byte[]? PasswordUtf16 { get; set; }    // idem

    // Linux, Connect / TestIke : identifiant saisi pour cette connexion seulement (connexion partagée dont
    // l'identifiant est vide). Comme Psk / PasswordUtf16 dans ce mode, il ne sert qu'à compléter ce qui manque
    // au coffre du service et n'est jamais enregistré. Ignoré sous Windows (le profil envoyé le contient).
    public string? Identity { get; set; }

    // Export/import du format .fvpn (Linux) : mot de passe de protection du fichier choisi par l'utilisateur,
    // et contenu chiffré du fichier à importer. BundleData est effacé après usage (déjà chiffré, mais par prudence).
    public string? Passphrase { get; set; }       // ExportProfile, ImportBundle
    public byte[]? BundleData { get; set; }        // ImportBundle : octets du fichier .fvpn

    public void Wipe()
    {
        if (Psk is not null) Array.Clear(Psk);
        if (PasswordUtf16 is not null) Array.Clear(PasswordUtf16);
        if (BundleData is not null) Array.Clear(BundleData);
        Passphrase = null;   // chaîne immuable : on la libère pour le ramasse-miettes (pas d'effacement en place possible)
    }
}

public enum IpcEventKind { Status, Log, Profiles, Result, Update }

// Service -> application
public sealed class IpcEvent
{
    public IpcEventKind Kind { get; set; }
    public IpcStatus? Status { get; set; }
    public string? Log { get; set; }
    public List<VpnProfile>? Profiles { get; set; }   // Profiles : connexions du coffre du service (sans secrets)
    public List<Guid>? MissingPsk { get; set; }       // Profiles : connexions dont la PSK n'est pas encore saisie
    public List<Guid>? MissingPassword { get; set; }  // Profiles : connexions dont le mot de passe n'est pas saisi
    // Profiles : connexions que ce compte peut utiliser mais pas modifier (partagées : administrateurs seulement).
    // Absent (ancien service) : toutes modifiables, comme avant.
    public List<Guid>? ReadOnlyProfiles { get; set; }
    public Guid? RequestId { get; set; }              // Result : requête concernée
    public bool Ok { get; set; }
    public List<string>? Errors { get; set; }
    public byte[]? Blob { get; set; }                 // Result d'un ExportProfile : contenu chiffré du fichier .fvpn
    public IpcUpdateStatus? Update { get; set; }      // Update : étape de la mise à jour faite par le service
}

// Étapes d'une mise à jour faite par le service :
//  Checking → Downloading → Verifying → Extracting → Applying (connexions coupées, le service va s'arrêter et
//  revenir en nouvelle version : les applications se relancent) ; Failed (refus ou échec, Error) ;
//  Done (envoyé par le service redémarré : mise à jour installée).
public enum IpcUpdateStage { Checking, Downloading, Verifying, Extracting, Applying, Done, Failed }

public sealed class IpcUpdateStatus
{
    public IpcUpdateStage Stage { get; set; }
    public string? Version { get; set; }   // version installée (ou visée)
    public long Done { get; set; }         // Downloading : octets reçus
    public long Total { get; set; }        // Downloading : taille du fichier
    public string? Error { get; set; }     // Failed : raison, prête à afficher
}

// Instantané de toutes les connexions, envoyé à chaque changement et toutes les secondes s'il y en a une active
public sealed class IpcStatus
{
    public List<IpcSessionStatus> Sessions { get; set; } = new();
    public bool TestRunning { get; set; }
}

// Une connexion (active, en cours, ou terminée sur un problème encore à afficher)
public sealed class IpcSessionStatus
{
    public Guid ProfileId { get; set; }
    public string State { get; set; } = "Disconnected";   // Disconnected, Connecting, Connected, Disconnecting
    public string Description { get; set; } = "";
    public string? ProfileName { get; set; }
    public string? AssignedIp { get; set; }
    public string? Device { get; set; }
    public DateTime? ConnectedSince { get; set; }
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }
    public string? ProblemStage { get; set; }
    public string? ProblemCause { get; set; }
    public string? ProblemAdvice { get; set; }
    public bool ProblemIsError { get; set; }
    public bool ServerChanged { get; set; }       // bloquée : ce n'est pas le FortiGate habituel (« Faire confiance » possible)
    public int SecurityAlerts { get; set; }       // alertes d'attaque depuis le début de la connexion
    public bool FullTunnel { get; set; }          // pas de split tunnel : tout le trafic IPv4 passe par le site
}
