using System.ComponentModel;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.App.Localization;

// Textes de l'interface en français et en anglais.
// XAML : Text="{Binding [Cle], Source={x:Static loc:Tr.I}}" ; code : Tr.T("Cle").
// Changer de langue (Tr.I.Language) met à jour tous les textes liés immédiatement.
public sealed class Tr : INotifyPropertyChanged
{
    public static Tr I { get; } = new();

    public event PropertyChangedEventHandler? PropertyChanged;

    public UiLanguage Language
    {
        get => Loc.Language;
        set
        {
            if (Loc.Language == value) return;
            Loc.Language = value;   // aussi utilisé par les messages du moteur
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs("Item[]"));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Language)));
        }
    }

    public string this[string key] => T(key);

    public static string T(string key) =>
        Texts.TryGetValue(key, out var t) ? (Loc.IsEnglish ? t.En : t.Fr) : key;

    private static readonly Dictionary<string, (string Fr, string En)> Texts = new()
    {
        // Barre latérale
        ["Subtitle"] = ("Client VPN IKEv2", "IKEv2 VPN client"),
        ["Connections"] = ("CONNEXIONS", "CONNECTIONS"),
        ["AddConnection"] = ("Ajouter une connexion", "Add a connection"),
        ["Import"] = ("Importer", "Import"),
        ["ImportTip"] = ("Importer des connexions depuis un fichier FortiClient (.conf)", "Import connections from a FortiClient file (.conf)"),
        ["ImportTitle"] = ("Importer depuis FortiClient", "Import from FortiClient"),
        ["ImportPickTitle"] = ("Choisis le fichier de configuration FortiClient", "Choose the FortiClient configuration file"),
        ["ImportSummary"] = ("{0} connexion(s) trouvée(s). Les importer ?\n\nLe serveur et les réglages de chiffrement sont repris. La PSK, l'identifiant et le mot de passe restent à saisir dans chaque fiche : FortiClient les chiffre avec une clé qu'il ne laisse pas lire.",
                             "{0} connection(s) found. Import them?\n\nThe server and encryption settings are reused. The PSK, username and password still have to be entered in each profile: FortiClient encrypts them with a key it does not allow reading."),
        ["ImportSkipped"] = ("Ignorées ({0}) : {1}", "Skipped ({0}): {1}"),
        ["ImportNone"] = ("Aucune connexion IPsec IKEv2 à importer dans ce fichier.", "No IPsec IKEv2 connection to import in this file."),
        ["ImportDone"] = ("{0} connexion(s) importée(s). Ouvre chaque fiche (Modifier) pour saisir la PSK et le mot de passe.", "{0} connection(s) imported. Open each profile (Edit) to enter the PSK and password."),
        ["ImportFailed"] = ("Import impossible : {0}", "Cannot import: {0}"),
        ["ImportPartial"] = ("{0} importée(s), {1} en échec : {2}", "{0} imported, {1} failed: {2}"),
        ["ImportWarnings"] = ("{0} connexion(s) avec un avertissement (chiffrement ou réglage différent) : vérifie-les.", "{0} connection(s) with a warning (different encryption or setting): check them."),
        ["ImportFvpnTitle"] = ("Importer une sauvegarde FortiVpnClient", "Import a FortiVpnClient backup"),
        ["ImportFvpnDone"] = ("{0} connexion(s) importée(s) avec leurs secrets. Prêtes à se connecter.", "{0} connection(s) imported with their secrets. Ready to connect."),

        // Export (sauvegarde chiffrée au format .fvpn)
        ["Export"] = ("Exporter", "Export"),
        ["ExportTip"] = ("Exporter la connexion choisie dans un fichier chiffré (.fvpn), réutilisable sur une autre machine", "Export the selected connection to an encrypted file (.fvpn), reusable on another machine"),
        ["ExportTitle"] = ("Exporter la connexion", "Export the connection"),
        ["ExportPickTitle"] = ("Enregistrer la sauvegarde chiffrée", "Save the encrypted backup"),
        ["ExportNoSecrets"] = ("Cette connexion n'a pas encore sa PSK et son mot de passe : complète-la (Modifier) avant de l'exporter.", "This connection does not have its PSK and password yet: complete it (Edit) before exporting it."),
        ["ExportDone"] = ("Connexion « {0} » exportée (fichier chiffré .fvpn).", "Connection \"{0}\" exported (encrypted .fvpn file)."),
        ["ExportFailed"] = ("Export impossible : {0}", "Cannot export: {0}"),

        // Fenêtre de mot de passe du fichier .fvpn
        ["PassphraseSetTitle"] = ("Protéger la sauvegarde", "Protect the backup"),
        ["PassphraseEnterTitle"] = ("Ouvrir la sauvegarde", "Open the backup"),
        ["PassphraseSetIntro"] = ("Choisis un mot de passe pour chiffrer ce fichier. Il sera demandé à l'import.", "Choose a password to encrypt this file. It will be asked for on import."),
        ["PassphraseEnterIntro"] = ("Saisis le mot de passe qui protège ce fichier.", "Enter the password protecting this file."),
        ["PassphraseLabel"] = ("Mot de passe", "Password"),
        ["PassphraseConfirmLabel"] = ("Confirmer le mot de passe", "Confirm the password"),
        ["PassphraseExportHint"] = ("Le fichier contient la PSK, l'identifiant et le mot de passe, chiffrés. 12 caractères au moins (une phrase est idéale). Sans ce mot de passe, il est illisible : note-le.", "The file holds the PSK, username and password, encrypted. At least 12 characters (a passphrase is ideal). Without this password it is unreadable: note it down."),
        ["PassphraseImportHint"] = ("C'est le mot de passe choisi au moment de l'export, pas celui du VPN.", "This is the password chosen when exporting, not the VPN password."),
        ["PassphraseEmpty"] = ("Le mot de passe est obligatoire.", "The password is required."),
        ["PassphraseTooShort"] = ("Choisis un mot de passe d'au moins 12 caractères.", "Choose a password of at least 12 characters."),
        ["PassphraseTooSimple"] = ("Ce mot de passe est trop simple : évite un seul caractère répété.", "This password is too simple: avoid a single repeated character."),
        ["PassphraseMismatch"] = ("Les deux mots de passe ne correspondent pas.", "The two passwords do not match."),

        ["Edit"] = ("Modifier", "Edit"),
        ["Delete"] = ("Supprimer", "Delete"),
        ["EmptyHint"] = ("Aucune connexion pour l'instant. Clique sur + pour en créer une.", "No connection yet. Click + to create one."),
        ["Theme"] = ("Thème", "Theme"),
        ["CarnivalOn"] = ("Activer le carnaval", "Turn on carnival"),
        ["CarnivalOff"] = ("Désactiver le carnaval", "Turn off carnival"),
        ["CarnivalTip"] = ("Confettis et couleurs du carnaval — automatique pendant la saison (Épiphanie au mercredi des Cendres)",
                           "Carnival confetti and colours — automatic during the season (Epiphany to Ash Wednesday)"),
        ["ThemePink"] = ("Rose", "Pink"),
        ["ThemeDark"] = ("Sombre", "Dark"),
        ["ThemeLight"] = ("Clair", "Light"),
        ["ThemeMadras"] = ("Madras", "Madras"),
        ["ThemeCustom"] = ("Personnalisé…", "Custom…"),

        // Fenêtre « Couleurs » (thème personnalisé)
        ["ColorsTitle"] = ("Couleurs", "Colors"),
        ["ColorsIntro"] = ("Choisis ta couleur d'accent et ton fond : l'application change tout de suite. La luminosité est ajustée si besoin pour que le texte reste lisible.",
                           "Pick your accent color and background: the app changes right away. Brightness is adjusted if needed so text stays readable."),
        ["ColorsAccent"] = ("Couleur d'accent", "Accent color"),
        ["ColorsHexHint"] = ("Ou un code couleur : #RGB ou #RRGGBB (ex. #7C4DFF).", "Or a color code: #RGB or #RRGGBB (e.g. #7C4DFF)."),
        ["ColorsInvalid"] = ("Code couleur invalide : utilise #RGB ou #RRGGBB.", "Invalid color code: use #RGB or #RRGGBB."),
        ["ColorsBase"] = ("Fond", "Background"),
        ["ColorsBaseLight"] = ("Clair", "Light"),
        ["ColorsBaseDark"] = ("Sombre", "Dark"),
        ["ColorsTint"] = ("Teinte du fond (facultatif)", "Background tint (optional)"),
        ["ColorsTintNone"] = ("Aucune", "None"),
        ["ColorsTintHint"] = ("Code couleur, ou vide pour un fond neutre.", "Color code, or empty for a neutral background."),
        ["ColorsReset"] = ("Réinitialiser", "Reset"),
        ["ColorsResetTip"] = ("Revenir aux couleurs par défaut du thème personnalisé", "Go back to the custom theme's default colors"),
        ["Language"] = ("Langue", "Language"),

        // À propos et mises à jour
        ["About"] = ("À propos", "About"),
        ["AboutTip"] = ("Version, licence et mises à jour", "Version, license and updates"),
        ["AboutDescription"] = ("Client VPN IKEv2 open source pour FortiGate (Windows et Linux).", "Open-source IKEv2 VPN client for FortiGate (Windows and Linux)."),
        ["AboutVersion"] = ("Version {0}", "Version {0}"),
        ["AboutLicense"] = ("Licence MIT", "MIT License"),
        ["AboutRepoTip"] = ("Ouvrir la page du projet dans le navigateur", "Open the project page in the browser"),
        ["UpdateChecking"] = ("Vérification…", "Checking…"),
        ["UpdateUpToDate"] = ("Tu as la dernière version.", "You have the latest version."),
        ["UpdateNewVersion"] = ("Nouvelle version disponible : {0}", "New version available: {0}"),
        ["UpdateFailed"] = ("Vérification impossible (pas d'accès à Internet ?)", "Could not check (no Internet access?)"),
        ["UpdateDownload"] = ("Télécharger", "Download"),
        ["UpdateDownloadTip"] = ("Ouvre la page de la nouvelle version dans le navigateur (rien n'est installé automatiquement)", "Opens the new version's page in the browser (nothing is installed automatically)"),
        ["UpdateCheckNow"] = ("Vérifier maintenant", "Check now"),
        ["UpdateAuto"] = ("Vérifier automatiquement les mises à jour", "Check for updates automatically"),
        ["UpdatePill"] = ("Mise à jour v{0}", "Update v{0}"),
        ["UpdatePillTip"] = ("Une nouvelle version est disponible : voir les détails", "A new version is available: see the details"),
        ["UpdateAvailableTitle"] = ("Mise à jour disponible", "Update available"),
        ["UpdateAvailableText"] = ("FortiVpnClient {0} est disponible (tu as la {1}).", "FortiVpnClient {0} is available (you have {1})."),
        // Installation intégrée (version portable Windows, et version installée par le service)
        ["UpdateInstall"] = ("Installer", "Install"),
        ["UpdateInstallTip"] = ("Télécharge la nouvelle version depuis GitHub, la vérifie, remplace les fichiers et redémarre l'application", "Downloads the new version from GitHub, verifies it, replaces the files and restarts the application"),
        ["UpdatePillInstallTip"] = ("Une nouvelle version est disponible : cliquer pour l'installer", "A new version is available: click to install it"),
        ["UpdateClickToInstall"] = ("Clique ici pour l'installer.", "Click here to install it."),
        ["UpdateInstallTitle"] = ("Installer la version {0} maintenant ?", "Install version {0} now?"),
        ["UpdateInstallText"] = ("L'application va télécharger la version {0} depuis GitHub, vérifier son empreinte SHA-256 et la signature de wintun.dll, remplacer ses fichiers dans ce dossier puis redémarrer.\n\nTu as actuellement la version {1}.",
                                 "The application will download version {0} from GitHub, verify its SHA-256 checksum and the wintun.dll signature, replace its files in this folder, then restart.\n\nYou currently have version {1}."),
        ["UpdateInstallVpn"] = ("Les connexions VPN actives seront déconnectées avant le redémarrage.", "Active VPN connections will be disconnected before the restart."),
        ["UpdateInstallVpnActive"] = ("Des connexions VPN sont actives : elles seront déconnectées avant le redémarrage (à refaire ensuite).", "VPN connections are active: they will be disconnected before the restart (reconnect afterwards)."),
        ["UpdateLater"] = ("Plus tard", "Later"),
        ["UpdateWhatsNew"] = ("Voir les nouveautés", "See what's new"),
        ["UpdateDownloading"] = ("Téléchargement… {0} / {1} Mo", "Downloading… {0} / {1} MB"),
        ["UpdateVerifying"] = ("Vérification de l'empreinte SHA-256…", "Verifying the SHA-256 checksum…"),
        ["UpdateExtracting"] = ("Décompression et vérification des fichiers…", "Extracting and verifying the files…"),
        ["UpdateInstalling"] = ("Remplacement des fichiers…", "Replacing the files…"),
        ["UpdateRestarting"] = ("Déconnexion et redémarrage de l'application…", "Disconnecting and restarting the application…"),
        ["UpdateInstallFailedTitle"] = ("La mise à jour a échoué", "The update failed"),
        ["UpdateInstallFailed"] = ("Raison : {0}\n\nTu peux télécharger la nouvelle version toi-même depuis sa page sur GitHub.", "Reason: {0}\n\nYou can download the new version yourself from its page on GitHub."),
        ["UpdateOpenPage"] = ("Ouvrir la page de la version", "Open the release page"),
        ["UpdateUnexpectedLocation"] = ("l'application ne tourne pas depuis la version portable (FortiVpnClient.exe seul dans son dossier)", "the application is not running from the portable version (FortiVpnClient.exe alone in its folder)"),
        ["UpdateInstalled"] = ("Mise à jour installée : version {0}", "Update installed: version {0}"),
        ["UpdateRestartFailed"] = ("La nouvelle version est installée mais l'application n'a pas pu redémarrer ({0}). Relance FortiVpnClient.exe.", "The new version is installed but the application could not restart ({0}). Start FortiVpnClient.exe again."),
        // Installation intégrée de la version installée (faite par le service Windows)
        ["UpdateInstallTextService"] = ("Le service FortiVpnClient va télécharger la version {0} depuis GitHub, vérifier son empreinte SHA-256, la version des programmes et la signature de wintun.dll, puis remplacer les fichiers dans Program Files et redémarrer. L'application redémarre ensuite toute seule.\n\nTu as actuellement la version {1}.",
                                        "The FortiVpnClient service will download version {0} from GitHub, verify its SHA-256 checksum, the program versions and the wintun.dll signature, then replace the files in Program Files and restart. The application then restarts by itself.\n\nYou currently have version {1}."),
        ["UpdateInstallVpnService"] = ("Toutes les connexions VPN de l'ordinateur seront coupées pendant la mise à jour (moins d'une minute) : à refaire ensuite.",
                                       "All VPN connections on this computer will be closed during the update (less than a minute): reconnect afterwards."),
        ["UpdateServiceChecking"] = ("Le service recherche la dernière version…", "The service is looking for the latest version…"),
        ["UpdateServiceInstalling"] = ("Le service installe la nouvelle version : connexions coupées, l'application va redémarrer…",
                                       "The service is installing the new version: connections closed, the application will restart…"),
        ["UpdateServiceUnavailable"] = ("le service FortiVpnClient est injoignable", "the FortiVpnClient service is unreachable"),
        ["UpdateServiceNoAnswer"] = ("le service FortiVpnClient n'a pas répondu à la demande de mise à jour", "the FortiVpnClient service did not answer the update request"),
        ["UpdateServiceApplyingLog"] = ("Le service installe la version {0} : l'application redémarrera quand il sera revenu", "The service is installing version {0}: the application will restart once it is back"),
        ["UpdateServiceNotBack"] = ("Le service FortiVpnClient n'est pas revenu après la mise à jour. L'application redémarre quand même ; si le problème continue, réinstalle FortiVpnClient avec install.ps1 (journal : C:\\ProgramData\\FortiVpnClient\\update.log, lisible en administrateur).",
                                    "The FortiVpnClient service did not come back after the update. The application restarts anyway; if the problem persists, reinstall FortiVpnClient with install.ps1 (log: C:\\ProgramData\\FortiVpnClient\\update.log, readable as administrator)."),
        ["UpdateServiceFailedAfterRestart"] = ("La mise à jour vers la version {0} a échoué : {1}\n\nOuvrir la page de la version pour l'installer toi-même ?",
                                               "The update to version {0} failed: {1}\n\nOpen the release page to install it yourself?"),
        ["Close"] = ("Fermer", "Close"),

        // Carte d'état
        ["Disconnected"] = ("Déconnecté", "Disconnected"),
        ["Connected"] = ("Connecté", "Connected"),
        ["Connecting"] = ("Connexion…", "Connecting…"),
        ["TestRunning"] = ("Test en cours…", "Test running…"),
        ["ServiceDown"] = ("Service injoignable", "Service unreachable"),
        ["SubConnected"] = ("Tunnel actif vers « {0} ». Ton trafic Internet reste sur ta box.", "Tunnel active to \"{0}\". Your Internet traffic stays on your router."),
        ["SubConnectedFull"] = ("Tunnel actif vers « {0} ». Tout ton trafic passe par le site (pas de split tunnel).", "Tunnel active to \"{0}\". All your traffic goes through the site (no split tunnel)."),
        ["SubTest"] = ("Les résultats s'affichent dans le journal.", "Results are shown in the log."),
        ["SubReady"] = ("Prêt à se connecter à « {0} ».", "Ready to connect to \"{0}\"."),
        ["SubNoProfile"] = ("Crée ou choisis une connexion dans la liste de gauche.", "Create or pick a connection in the list on the left."),
        ["SubServiceDown"] = ("Le service FortiVpnClient ne répond pas. Voir le bandeau ci-dessous.", "The FortiVpnClient service does not respond. See the banner below."),
        ["Connect"] = ("Se connecter", "Connect"),
        ["Disconnect"] = ("Se déconnecter", "Disconnect"),
        ["Wait"] = ("Patiente…", "Please wait…"),
        ["Duration"] = ("Durée", "Duration"),
        ["Sent"] = ("Envoyé", "Sent"),
        ["Received"] = ("Reçu", "Received"),
        ["InternalIp"] = ("IP interne", "Internal IP"),
        ["ToDo"] = ("À faire : {0}", "To do: {0}"),

        // Journal
        ["Log"] = ("JOURNAL", "LOG"),
        ["Status"] = ("Statut", "Status"),
        ["StatusTip"] = ("Écrit l'état détaillé dans le journal", "Writes the detailed state to the log"),
        ["TestTunTip"] = ("Teste l'adaptateur réseau local (20 s), sans le FortiGate", "Tests the local network adapter (20 s), without the FortiGate"),
        ["TestIkeTip"] = ("Connexion de test complète pendant 60 s, avec détails techniques", "Full test connection for 60 s, with technical details"),
        ["Clear"] = ("Effacer", "Clear"),
        ["ClearTip"] = ("Vider le journal", "Clear the log"),

        // Profils
        ["ProfileCreated"] = ("Profil « {0} » créé", "Profile \"{0}\" created"),
        ["ProfileEdited"] = ("Profil « {0} » modifié", "Profile \"{0}\" edited"),
        ["ProfileDeleted"] = ("Profil « {0} » supprimé (et ses secrets du coffre Windows)", "Profile \"{0}\" deleted (and its secrets from the Windows vault)"),
        ["LegacyImported"] = ("Anciens secrets déplacés dans le coffre Windows, fichiers psk.bin et eap.bin supprimés", "Old secrets moved to the Windows vault, psk.bin and eap.bin deleted"),
        ["DeleteTitle"] = ("Supprimer le profil", "Delete profile"),
        ["DeleteConfirm"] = ("Supprimer le profil « {0} » ?\n\nSa PSK et son mot de passe seront aussi effacés du coffre Windows. Cette action est définitive.",
                             "Delete profile \"{0}\"?\n\nIts PSK and password will also be erased from the Windows vault. This cannot be undone."),
        ["NoProfileYet"] = ("Aucun profil : clique sur + pour créer ta première connexion", "No profile: click + to create your first connection"),

        // Éditeur
        ["NewConnection"] = ("Nouvelle connexion", "New connection"),
        ["EditConnection"] = ("Modifier « {0} »", "Edit \"{0}\""),
        ["Name"] = ("Nom", "Name"),
        ["Server"] = ("Serveur", "Server"),
        ["ServerHint"] = ("Adresse IP ou nom DNS du FortiGate.", "IP address or DNS name of the FortiGate."),
        ["Identity"] = ("Identifiant", "Username"),
        ["RemoteNetworks"] = ("Réseaux distants (facultatif)", "Remote networks (optional)"),
        ["RemoteNetworksHint"] = ("Laisse vide : le FortiGate fournit lui-même ses réseaux (recommandé). Sinon un réseau par ligne, par exemple 10.0.0.0/24.",
                                  "Leave empty: the FortiGate provides its own networks (recommended). Otherwise one network per line, for example 10.0.0.0/24."),
        ["Encapsulation"] = ("Encapsulation", "Encapsulation"),
        ["TcpPort"] = ("Port TCP", "TCP port"),
        ["TransportUdpHint"] = ("UDP 500/4500 : le réglage habituel des FortiGate.",
                                "UDP 500/4500: the usual FortiGate setting."),
        ["TransportTcpHint"] = ("Pour un FortiGate réglé en « IPsec over TCP ». Le port doit être celui du FortiGate (souvent 443).",
                                "For a FortiGate set to \"IPsec over TCP\". The port must match the FortiGate's (often 443)."),
        ["TransportAutoHint"] = ("Essaie UDP, puis TCP si UDP ne répond pas (environ 5 s de plus dans ce cas).",
                                 "Tries UDP, then TCP if UDP does not answer (about 5 s longer in that case)."),
        ["Algorithms"] = ("Chiffrement", "Encryption"),
        ["Phase1Ike"] = ("Phase 1 (IKE)", "Phase 1 (IKE)"),
        ["Phase2Esp"] = ("Phase 2 (ESP, tunnel)", "Phase 2 (ESP, tunnel)"),
        ["EncryptionAlgo"] = ("Chiffrement", "Encryption"),
        ["HashPrf"] = ("Hachage (PRF / intégrité)", "Hash (PRF / integrity)"),
        ["DhGroupLabel"] = ("Groupe DH", "DH group"),
        ["IntegrityAlgo"] = ("Intégrité", "Integrity"),
        ["NotRecommended"] = (" (déconseillé)", " (not recommended)"),
        ["AlgorithmsHint"] = ("Doit correspondre à la Phase 1 et à la Phase 2 du FortiGate. Par défaut : AES-256-CBC, SHA-256, DH 21.",
                              "Must match the FortiGate's Phase 1 and Phase 2. Default: AES-256-CBC, SHA-256, DH 21."),
        ["Secrets"] = ("Secrets", "Secrets"),
        ["CompleteTitle"] = ("Compléter « {0} »", "Complete \"{0}\""),
        ["CompleteIntro"] = ("Il manque des informations pour se connecter à « {0} ». Ajoute-les :", "Some details are missing to connect to \"{0}\". Add them:"),
        ["SaveAndConnect"] = ("Enregistrer et se connecter", "Save and connect"),
        ["CompleteSecretsHint"] = ("Ces informations sont enregistrées dans le coffre et gardées pour les prochaines fois.", "These details are saved in the vault and kept for next time."),
        // Linux : connexion partagée que ce compte ne peut pas modifier
        ["CompleteIntroOnce"] = ("« {0} » est partagée entre les utilisateurs de l'ordinateur et il lui manque des informations. Saisis-les pour te connecter :",
                                 "\"{0}\" is shared between the users of this computer and some details are missing. Enter them to connect:"),
        ["CompleteOnceHint"] = ("Utilisées pour cette connexion seulement, jamais enregistrées. Pour les garder, un administrateur peut les enregistrer : sudo fortivpn edit \"{0}\"",
                                "Used for this connection only, never saved. To keep them, an administrator can save them: sudo fortivpn edit \"{0}\""),
        ["ConnectOnce"] = ("Se connecter", "Connect"),
        ["SharedReadOnlyTip"] = ("Connexion partagée : modifiable seulement par un administrateur (sudo fortivpn edit \"{0}\")",
                                 "Shared connection: only an administrator can change it (sudo fortivpn edit \"{0}\")"),
        ["ImportLegacy"] = ("Reprendre la PSK et le mot de passe de l'ancienne version", "Reuse the PSK and password from the old version"),
        ["ImportLegacyHint"] = ("Ils seront déplacés dans le coffre Windows, puis les anciens fichiers seront supprimés.", "They will be moved to the Windows vault, then the old files deleted."),
        ["Psk"] = ("PSK (clé pré-partagée)", "PSK (pre-shared key)"),
        ["Password"] = ("Mot de passe", "Password"),
        ["KeepSecretsHint"] = ("Laisse un champ vide pour garder le secret déjà enregistré.", "Leave a field empty to keep the saved secret."),
        ["VaultHint"] = ("Stockés dans le coffre-fort Windows (Gestionnaire d'identification), jamais réaffichés.", "Stored in the Windows credential vault (Credential Manager), never shown again."),
        ["Cancel"] = ("Annuler", "Cancel"),
        ["Save"] = ("Enregistrer", "Save"),
        ["SaveFailed"] = ("Enregistrement impossible : {0}", "Cannot save: {0}"),

        // Icône près de l'horloge
        ["TrayOpen"] = ("Ouvrir", "Open"),
        ["TrayQuit"] = ("Quitter", "Quit"),
        ["TrayConnected"] = ("connecté à {0}", "connected to {0}"),
        ["TrayConnectedMany"] = ("{0} connexions actives", "{0} active connections"),
        ["DisconnectAll"] = ("Tout déconnecter", "Disconnect all"),
        ["OthersActive"] = (" · Autres connexions actives : {0}", " · Other active connections: {0}"),
        ["TestNeedsIdle"] = ("Les tests se lancent quand aucune connexion n'est active", "Tests run only when no connection is active"),
        ["TrayDisconnected"] = ("déconnecté", "disconnected"),
        ["TrayConnecting"] = ("connexion…", "connecting…"),
        ["TrayServiceDown"] = ("service injoignable", "service unreachable"),
        ["TrayHidden"] = ("L'application reste disponible ici, près de l'horloge.", "The application stays available here, next to the clock."),
        ["QuitConfirm"] = ("Des connexions VPN sont actives. Tout déconnecter et quitter ?", "VPN connections are active. Disconnect all and quit?"),
        ["NotifyConnected"] = ("Connecté", "Connected"),
        ["NotifyConnectedText"] = ("Tunnel actif vers « {0} ».", "Tunnel active to \"{0}\"."),
        ["NotifyLost"] = ("Connexion coupée", "Connection lost"),
        ["NotifyFailed"] = ("Échec de connexion", "Connection failed"),
        ["NotifySecurity"] = ("Alerte de sécurité", "Security alert"),

        // FortiGate différent de celui enregistré (connexion bloquée)
        ["TrustServer"] = ("Faire confiance au nouveau serveur", "Trust the new server"),
        ["TrustServerConfirm"] = ("Ne confirme que si l'administrateur a changé le FortiGate ou son adresse. Sur un Wi-Fi public ou inconnu, ce changement peut être une tentative d'interception. Faire confiance au nouveau serveur ?",
                                  "Only confirm if the administrator changed the FortiGate or its address. On a public or unknown Wi-Fi, this change may be an interception attempt. Trust the new server?"),
        ["PortableElevation"] = ("En version portable, l'application a besoin des droits administrateur pour créer la connexion VPN.\n\nPour ne plus avoir cette demande à chaque lancement, installe l'application avec install.ps1.",
                                 "In the portable version, the application needs administrator rights to create the VPN connection.\n\nTo stop being asked at every launch, install the application with install.ps1."),
        ["Error"] = ("Erreur", "Error"),

        // Messages du ViewModel
        ["ServiceJoined"] = ("Service FortiVpnClient joint", "Connected to the FortiVpnClient service"),
        ["ServiceLost"] = ("Service FortiVpnClient injoignable", "FortiVpnClient service unreachable"),
        ["ServiceProblemCause"] = ("le service FortiVpnClient ne répond pas", "the FortiVpnClient service does not respond"),
        ["ServiceProblemAdvice"] = ("Démarre le service « FortiVpnClient » (services.msc) ou réinstalle l'application avec install.ps1.",
                                    "Start the \"FortiVpnClient\" service (services.msc) or reinstall the application with install.ps1."),
        ["ServiceStage"] = ("Service", "Service"),
        // Application Linux (Avalonia)
        ["ServiceProblemAdviceLinux"] = ("Démarre le service : sudo systemctl start fortivpnd. Si l'accès est refusé : sudo usermod -aG fortivpn $USER, puis ferme et rouvre ta session.",
                                         "Start the service: sudo systemctl start fortivpnd. If access is denied: sudo usermod -aG fortivpn $USER, then log out and back in."),
        ["VaultHintLinux"] = ("Gardés par le service dans /etc/fortivpnclient, lisible par root uniquement. L'application ne les relit jamais.",
                              "Kept by the service in /etc/fortivpnclient, readable by root only. The application never reads them back."),
        ["KeepRunningHint"] = ("Les connexions restent actives même si tu fermes l'application.",
                               "Connections stay active even if you close the application."),
        ["DeleteConfirmLinux"] = ("Supprimer la connexion « {0} » ?\n\nSa PSK et son mot de passe seront aussi effacés. Cette action est définitive.",
                                  "Delete connection \"{0}\"?\n\nIts PSK and password will also be erased. This cannot be undone."),
        ["Yes"] = ("Oui", "Yes"),
        ["No"] = ("Non", "No"),
        ["StatusLine"] = ("Statut : {0}", "Status: {0}"),
        ["TrafficLine"] = ("Envoyé {0} Ko, reçu {1} Ko, IP interne {2}", "Sent {0} KB, received {1} KB, internal IP {2}"),
        ["ProfilesUnreadable"] = ("Lecture des profils impossible : {0}", "Cannot read profiles: {0}"),
        ["DeleteFailed"] = ("Suppression impossible : {0}", "Cannot delete: {0}"),
        ["ServiceUnreachableCmd"] = ("Service injoignable : commande non envoyée", "Service unreachable: command not sent"),
        ["Busy"] = ("Une connexion ou un test est déjà en cours", "A connection or a test is already running"),
        ["PickProfile"] = ("Choisis ou crée une connexion d'abord", "Pick or create a connection first"),
        ["SecretsUnreadable"] = ("Secrets illisibles : {0}", "Cannot read secrets: {0}"),
    };

    public static string F(string key, params object?[] args) => string.Format(T(key), args);
}
