using System;
using System.ComponentModel;
using System.Net.Sockets;
using System.Security.Cryptography;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Session;

// Étapes de la connexion, dans l'ordre
public enum ConnectStage
{
    Profile,        // vérification du profil et des secrets
    Contact,        // IKE_SA_INIT : joindre le FortiGate
    PskAuth,        // IKE_AUTH avec la PSK
    UserAuth,       // EAP-MSCHAPv2 : identifiant et mot de passe
    Tunnel,         // Child SA, réseaux accordés
    Adapter,        // adaptateur WinTun et configuration Windows
    Session         // pendant la connexion
}

// Diagnostic lisible : ce qui s'est passé, et quoi faire
public sealed record Diagnosis(ConnectStage Stage, string Cause, string Advice)
{
    public string StageLabel => ConnectionDiagnostics.Label(Stage);
    public override string ToString() => Loc.T($"{StageLabel} : {Cause}. {Advice}", $"{StageLabel}: {Cause}. {Advice}");
}

// Traduit une erreur technique en cause probable et en conseil, selon l'étape où elle survient.
// Textes en français et en anglais (Loc.T), selon la langue choisie dans l'application.
public static class ConnectionDiagnostics
{
    private static string T(string fr, string en) => Loc.T(fr, en);

    public static string Label(ConnectStage stage) => stage switch
    {
        ConnectStage.Profile => T("Profil", "Profile"),
        ConnectStage.Contact => T("Contact du serveur", "Reaching the server"),
        ConnectStage.PskAuth => T("Authentification du site (PSK)", "Site authentication (PSK)"),
        ConnectStage.UserAuth => T("Identifiant et mot de passe", "Username and password"),
        ConnectStage.Tunnel => T("Ouverture du tunnel", "Opening the tunnel"),
        ConnectStage.Adapter => T("Configuration de Windows", "Windows configuration"),
        _ => "Session"
    };

    public static string Progress(ConnectStage stage) => stage switch
    {
        ConnectStage.Profile => T("vérification du profil", "checking the profile"),
        ConnectStage.Contact => T("contact du FortiGate", "reaching the FortiGate"),
        ConnectStage.PskAuth => T("authentification du site", "authenticating the site"),
        ConnectStage.UserAuth => T("vérification de l'identifiant et du mot de passe", "checking username and password"),
        ConnectStage.Tunnel => T("ouverture du tunnel", "opening the tunnel"),
        ConnectStage.Adapter => T("configuration de Windows", "configuring Windows"),
        _ => T("connecté", "connected")
    };

    public static Diagnosis Explain(ConnectStage stage, Exception ex) => ex switch
    {
        DiagnosisException d => d.Diagnosis,

        IkeNotifyException n => ExplainNotify(stage, n),

        IkeCredentialsRejectedException => new(stage,
            T("le FortiGate refuse l'identifiant ou le mot de passe", "the FortiGate rejects the username or password"),
            T("Vérifie l'identifiant et le mot de passe du profil (Modifier). Le compte est peut-être aussi désactivé ou verrouillé côté FortiGate.",
              "Check the profile's username and password (Edit). The account may also be disabled or locked on the FortiGate.")),

        IkeServerAuthenticationException => new(stage,
            T("le serveur n'a pas pu prouver qu'il est bien ton FortiGate", "the server could not prove it is your FortiGate"),
            stage == ConnectStage.PskAuth
                ? T("La PSK du profil ne correspond pas à celle du FortiGate : ressaisis-la (Modifier). Si elle est juste, le serveur joint n'est pas le bon.",
                    "The profile's PSK does not match the FortiGate's: re-enter it (Edit). If it is correct, you reached the wrong server.")
                : T("Connexion arrêtée par sécurité. Si ça se répète, vérifie l'adresse du serveur : ce n'est peut-être pas ton FortiGate.",
                    "Connection stopped for safety. If it happens again, check the server address: it may not be your FortiGate.")),

        SocketException { SocketErrorCode: SocketError.HostNotFound or SocketError.NoData or SocketError.TryAgain } => new(stage,
            T("le nom du serveur est introuvable (DNS)", "the server name cannot be found (DNS)"),
            T("Vérifie l'orthographe du serveur dans le profil, ou utilise son adresse IP. Vérifie aussi ta connexion Internet.",
              "Check the server spelling in the profile, or use its IP address. Also check your Internet connection.")),

        SocketException { SocketErrorCode: SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.NetworkDown } => new(stage,
            T("pas d'accès au réseau", "no network access"),
            T("Vérifie ta connexion Internet (Wi-Fi, câble).", "Check your Internet connection (Wi-Fi, cable).")),

        SocketException { SocketErrorCode: SocketError.ConnectionRefused or SocketError.ConnectionReset } when stage == ConnectStage.Contact => new(stage,
            T("le FortiGate refuse la connexion TCP sur ce port", "the FortiGate refuses the TCP connection on this port"),
            T("Vérifie le port TCP du profil (Modifier) : il doit être celui du FortiGate (« ike-tcp-port »), et le tunnel doit accepter l'encapsulation TCP.",
              "Check the profile's TCP port (Edit): it must match the FortiGate's (\"ike-tcp-port\"), and the tunnel must accept TCP encapsulation.")),

        TimeoutException when stage == ConnectStage.Contact => new(stage,
            T("le FortiGate ne répond pas", "the FortiGate does not respond"),
            T("Vérifie l'adresse du serveur et ta connexion Internet. Le réseau où tu es (Wi-Fi public, entreprise, hôtel) bloque peut-être le VPN (UDP 500). Si ce FortiGate est réglé en « IPsec over TCP », choisis l'encapsulation TCP dans le profil.",
              "Check the server address and your Internet connection. The network you are on (public Wi-Fi, company, hotel) may block VPNs (UDP 500). If this FortiGate is set to \"IPsec over TCP\", choose TCP encapsulation in the profile.")),

        TimeoutException => new(stage,
            T("le FortiGate a cessé de répondre en cours de connexion", "the FortiGate stopped responding during the connection"),
            T("Le réseau où tu es bloque peut-être le VPN (UDP 4500). Réessaie, essaie l'encapsulation TCP, ou teste depuis un autre réseau (partage de connexion du téléphone).",
              "The network you are on may block the VPN (UDP 4500). Try again, try TCP encapsulation, or test from another network (phone hotspot).")),

        CryptographicException => new(stage,
            T("réponse du FortiGate impossible à vérifier", "the FortiGate's response could not be verified"),
            stage == ConnectStage.PskAuth
                ? T("La PSK est probablement fausse : ressaisis-la (Modifier).", "The PSK is probably wrong: re-enter it (Edit).")
                : T("Réessaie. Si ça se répète, envoie le journal.", "Try again. If it happens again, send the log.")),

        DllNotFoundException => new(ConnectStage.Adapter,
            T("wintun.dll est introuvable", "wintun.dll is missing"),
            T("Réinstalle l'application : wintun.dll doit être à côté de l'exécutable.",
              "Reinstall the application: wintun.dll must be next to the executable.")),

        Win32Exception w when stage == ConnectStage.Profile => new(stage,
            T("le coffre-fort Windows est inaccessible", "the Windows credential vault is not accessible"),
            T($"Windows a répondu : {w.Message}", $"Windows replied: {w.Message}")),

        _ when stage == ConnectStage.Adapter && (ex.Message.Contains("administrateur") || ex.Message.Contains("administrator")) => new(stage,
            T("impossible de créer l'adaptateur réseau", "the network adapter cannot be created"),
            T("Lance l'application en administrateur (clic droit → Exécuter en tant qu'administrateur).",
              "Run the application as administrator (right-click → Run as administrator).")),

        _ => new(stage, ex.Message.TrimEnd('.'),
            T("Réessaie. Si ça se répète, envoie le journal (sans les adresses IP).",
              "Try again. If it happens again, send the log (without IP addresses)."))
    };

    private static Diagnosis ExplainNotify(ConnectStage stage, IkeNotifyException n) => n.Code switch
    {
        24 when stage == ConnectStage.UserAuth => new(stage,
            T("le FortiGate refuse l'identifiant ou le mot de passe", "the FortiGate rejects the username or password"),
            T("Vérifie l'identifiant et le mot de passe du profil (Modifier).", "Check the profile's username and password (Edit).")),
        24 => new(stage,
            T("le FortiGate refuse l'authentification du site", "the FortiGate rejects the site authentication"),
            T("Vérifie la PSK et l'identifiant du profil (Modifier) : l'un des deux ne correspond pas à la configuration du FortiGate.",
              "Check the profile's PSK and username (Edit): one of them does not match the FortiGate configuration.")),
        14 => new(stage,
            T("le FortiGate refuse les algorithmes de chiffrement proposés (NO_PROPOSAL_CHOSEN)",
              "the FortiGate rejects the proposed encryption algorithms (NO_PROPOSAL_CHOSEN)"),
            T("Choisis dans le profil (Modifier, carte « Chiffrement ») les mêmes algorithmes que la Phase 1 et la Phase 2 du FortiGate.",
              "In the profile (Edit, \"Encryption\" card), pick the same algorithms as the FortiGate's Phase 1 and Phase 2.")),
        17 => new(stage,
            T("le FortiGate attend un autre groupe Diffie-Hellman (INVALID_KE_PAYLOAD)",
              "the FortiGate expects another Diffie-Hellman group (INVALID_KE_PAYLOAD)"),
            T("Choisis dans le profil (Modifier, carte « Chiffrement ») un groupe DH autorisé dans la Phase 1 du FortiGate.",
              "In the profile (Edit, \"Encryption\" card), pick a DH group allowed in the FortiGate's Phase 1.")),
        38 => new(stage,
            T("le FortiGate refuse les réseaux demandés (TS_UNACCEPTABLE)", "the FortiGate rejects the requested networks (TS_UNACCEPTABLE)"),
            T("Vide « Réseaux distants » dans le profil (mode automatique), ou corrige-les.",
              "Clear \"Remote networks\" in the profile (automatic mode), or fix them.")),
        36 => new(stage,
            T("le FortiGate n'a plus d'adresse IP interne disponible (INTERNAL_ADDRESS_FAILURE)",
              "the FortiGate has no internal IP address left (INTERNAL_ADDRESS_FAILURE)"),
            T("La plage d'adresses du VPN est pleine, ou d'anciennes sessions l'occupent encore. Réessaie dans quelques minutes.",
              "The VPN address pool is full, or old sessions still use it. Try again in a few minutes.")),
        37 => new(stage,
            T("le FortiGate exige le Config Mode (FAILED_CP_REQUIRED)", "the FortiGate requires Config Mode (FAILED_CP_REQUIRED)"),
            T("Configuration inattendue côté FortiGate : envoie le journal.", "Unexpected FortiGate configuration: send the log.")),
        5 => new(stage,
            T("le serveur ne parle pas IKEv2 (INVALID_MAJOR_VERSION)", "the server does not speak IKEv2 (INVALID_MAJOR_VERSION)"),
            T("La Phase 1 du FortiGate doit être en IKEv2.", "The FortiGate's Phase 1 must use IKEv2.")),
        _ => new(stage,
            T($"le FortiGate a renvoyé l'erreur {n.NotifyName} ({n.Code})", $"the FortiGate returned error {n.NotifyName} ({n.Code})"),
            T("Envoie le journal pour analyse.", "Send the log for analysis."))
    };
}

// Erreur dont le diagnostic est déjà connu au moment où on la lève
public sealed class DiagnosisException : Exception
{
    public Diagnosis Diagnosis { get; }
    public DiagnosisException(ConnectStage stage, string cause, string advice)
        : base(cause) => Diagnosis = new Diagnosis(stage, cause, advice);
}
