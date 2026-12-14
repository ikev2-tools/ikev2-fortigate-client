# Changelog

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions [SemVer](https://semver.org/lang/fr/).

## [1.3.0] - 2026-12-14

### Ajouté
- **Fenêtre « À propos »** (bouton ⓘ en bas à gauche) : version, licence, lien vers le dépôt GitHub.
- **Vérification des mises à jour** : au démarrage puis toutes les 24 h, l'application demande à GitHub la dernière version publiée (seul le numéro de version de l'application est envoyé). Si une version plus récente existe : notification (une fois par version) et pastille « Mise à jour vX.Y.Z » ; le bouton « Télécharger » ouvre la page de la Release, rien n'est téléchargé ni installé automatiquement. Désactivable dans « À propos ».
- CLI : `fortivpn version` (version, lien du dépôt, mise à jour disponible).

### Sécurité
- Seules les adresses du dépôt officiel peuvent être ouvertes depuis la vérification (https, github.com, chemin du dépôt) ; pas de redirection suivie, réponse limitée à 1 Mo.

## [1.2.0] - 2026-12-14

Version de sécurité, issue d'un audit complet du code (paquets réseau, cryptographie, droits locaux, secrets).

### Sécurité
- **Empreintes du FortiGate durcies** : le dossier `%ProgramData%\FortiVpnClient` est repris s'il a été créé par un autre utilisateur (propriétaire et droits revérifiés à chaque usage, liens et jonctions refusés, fichier temporaire imprévisible). Un fichier d'empreintes illisible ou modifié **bloque** la connexion au lieu d'ignorer la vérification.
- **Chaque connexion appartient à son créateur** : un autre compte du même PC ne peut plus la voir, l'exporter, la modifier, la supprimer, la déconnecter ni lire son journal (service Windows et démon Linux). Les connexions existantes restent utilisables par tous mais ne sont modifiables que par un administrateur.
- **Changer le serveur ou l'identifiant d'une connexion efface sa PSK et son mot de passe** (ils ne peuvent plus être envoyés à un autre serveur).
- **Adresse interne attribuée par le FortiGate vérifiée** : refusée si elle est spéciale (boucle locale, multicast…), égale à celle du serveur ou déjà utilisée par une carte active du PC ; une carte active n'est plus jamais modifiée.
- **Paquets IKE falsifiés ignorés** pendant la connexion au lieu de la faire échouer ; numéros de messages du FortiGate contrôlés (rejeu bloqué) ; seuls les paquets authentifiés comptent comme signe de vie du tunnel.
- **Limites** : 256 routes au maximum ; contrôles de longueur sur tous les champs reçus.
- **`wintun.dll`** : signature WireGuard LLC vérifiée à l'installation et avant chaque chargement (chargée par chemin complet).
- **Exports `.fvpn`** : phrase de passe d'au moins 12 caractères (les anciens fichiers s'importent toujours) ; nombre d'itérations imposé.
- Clés et valeurs sensibles effacées de la mémoire avec `CryptographicOperations.ZeroMemory`, y compris les résidus de dérivation et les clés d'authentification dès la fin de la connexion.
- Hooks de démarrage .NET désactivés ; tube nommé jamais libéré (anti-squat) ; au plus 2 connexions IPC par utilisateur non administrateur.
- BouncyCastle 2.7.0.

### Modifié
- La limite connue de PSK + EAP-MSCHAPv2 est documentée honnêtement (README).
- Les numéros de version des paquets sont lus dans le projet ; publication GitHub automatisée (`release.ps1`, empreintes `SHA256SUMS.txt`).

## [1.1.0] - 2026-12-14

### Ajouté
- Journal visuel : pastilles colorées (succès, avertissement, erreur, sécurité), étiquette de connexion, lignes de détail.
- Empreinte du FortiGate (trust on first use) : connexion bloquée avant l'envoi du mot de passe si le serveur a changé, bouton « Faire confiance au nouveau serveur », `sudo fortivpn trust <nom>`.
- Alertes d'attaque : paquets falsifiés, rejoués ou usurpés → alerte dans le journal et notification.

### Corrigé
- Erreur 5010 « L'objet existe déjà » quand la carte de FortiClient garde l'adresse du pool.
- MTU du tunnel Windows fixé à 1400.

### Modifié
- Tous les messages du moteur suivent la langue choisie (français / anglais).

## [1.0.0] - 2026-12-13

Première version publique : client IKEv2 (PSK + EAP-MSCHAPv2, AES-256 / SHA-256 / DH 20) pour FortiGate, Windows (WPF, service, portable) et Linux (GUI, CLI, démon, paquets .deb / Arch), plusieurs connexions simultanées, import / export chiffré `.fvpn`.
