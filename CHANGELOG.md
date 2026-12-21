# Changelog

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions [SemVer](https://semver.org/lang/fr/).

## [1.5.3] - 2026-12-21

### Corrigé
- **Linux, connexions partagées** : un utilisateur ne pouvait pas se connecter à une connexion partagée (créée en root avec `sudo fortivpn add`) à laquelle il manquait l'identifiant, la PSK ou le mot de passe. La fenêtre « Compléter » tentait de l'enregistrer et le service refusait (« Cette connexion est partagée entre les utilisateurs de l'ordinateur… »).
  - Ce qui manque est maintenant demandé **pour cette connexion seulement** : c'est envoyé avec la demande de connexion et jamais enregistré. Un secret déjà enregistré par l'administrateur reste toujours celui utilisé.
  - Un mot de passe enregistré sans identifiant n'est jamais associé à un identifiant saisi par un autre utilisateur.
  - Ça marche aussi depuis « Se connecter » dans le menu de l'icône.
  - Les boutons Modifier, Supprimer et Exporter sont grisés pour ces connexions, avec la commande à lancer en root (`sudo fortivpn edit "<nom>"`).
- **Linux, menu de l'icône près de l'horloge** : une fois connecté, le menu s'ouvrait une fois sur deux et « Déconnecter » restait sans effet. Le menu était remplacé à chaque mise à jour des compteurs, toutes les secondes ; il n'est plus reconstruit que quand son contenu change.
- **Paquets Linux** : ils dépendent maintenant d'OpenSSL (`libssl`). .NET s'en sert pour le chiffrement sous Linux, et une installation minimale sans OpenSSL plantait à la première connexion.

## [1.5.2] - 2026-12-17

### Corrigé
- **Linux** : les icônes dessinées sont maintenant centrées dans leur case. Le cadenas de l'état de connexion, le bouclier du logo et les autres icônes plus hautes que larges étaient décalés d'environ 3 px vers la gauche dans leur pastille ronde (#3).

## [1.5.1] - 2026-12-15

### Modifié
- **FortiGate en tunnel complet** (Phase 2 en `0.0.0.0/0` sans liste split tunnel) : la connexion n'échoue plus.
  - Si « Réseaux distants » est rempli dans le profil, seuls ces réseaux passent par le VPN (avant, l'erreur arrivait même avec ce champ rempli).
  - Sinon, **tout le trafic IPv4 passe par le site**, comme avec FortiClient : routes `0.0.0.0/1` et `128.0.0.0/1` sur le tunnel. L'adresse du FortiGate garde une route par ta box (retirée à la déconnexion), et les réseaux locaux restent joignables.
  - Un avertissement s'affiche dans le journal et le bandeau. L'état de la connexion indique « Tout ton trafic passe par le site (pas de split tunnel) », sous Windows, sous Linux et dans `fortivpn status`.
  - Un tunnel complet est refusé si une autre connexion est active, et aucune autre connexion ne démarre tant qu'il est actif.
  - Le « Test IKE » ne lance pas le tunnel de 60 s dans ce cas.

## [1.5.0] - 2026-12-15

### Ajouté
- **Couleurs personnalisées** : nouvelle pastille de thème « Personnalisé… » (Windows et Linux). Elle ouvre une fenêtre « Couleurs » avec :
  - une couleur d'accent : 10 couleurs prêtes ou n'importe quel code (`#RRGGBB`) ;
  - un fond clair ou sombre, et une teinte de fond facultative ;
  - un aperçu en direct, avec Annuler, Réinitialiser et Enregistrer.
  
  Toute la palette est calculée à partir de ces couleurs, avec un contraste du texte garanti. Les couleurs d'état (connecté, erreur…) ne changent pas.
- **Mise à jour directe de la version installée** (Windows, avec le service) : quand une nouvelle version existe, « Installer » demande au service de faire la mise à jour. Le service :
  - relit lui-même la dernière version sur GitHub ;
  - la télécharge dans un dossier réservé au système ;
  - vérifie son empreinte SHA-256, la version des programmes et la signature de `wintun.dll` ;
  - coupe proprement les connexions VPN ;
  - remplace les fichiers de Program Files, avec retour en arrière en cas d'échec, puis redémarre.
  
  L'application suit la progression puis se relance sur la nouvelle version. Seul un administrateur peut lancer la mise à jour pendant que les VPN d'un autre compte sont actifs. Pour passer de 1.4.0 à 1.5.0, la version installée se met encore à jour avec `install.ps1` ; elle se mettra à jour seule à partir de la version suivante.

## [1.4.0] - 2026-12-14

### Ajouté
- **Algorithmes au choix pour chaque connexion** ([#2](https://github.com/ikev2-tools/ikev2-fortigate-client/issues/2)) : nouvelle carte « Chiffrement » dans la fiche de connexion (Windows, Linux et `fortivpn` en ligne de commande).
  - Phase 1 : AES-128/192/256-CBC ou AES-128/256-GCM ; hachage SHA-1, SHA-256, SHA-384 ou SHA-512 ; groupe DH 14 à 18 (MODP), 19 à 21 (ECP), 31 (Curve25519) ou 32 (Curve448).
  - Phase 2 (tunnel ESP) : AES-CBC ou AES-GCM ; intégrité SHA-1 à SHA-512.
  - Par défaut : AES-256-CBC / SHA-256 / **DH 21** pour une nouvelle connexion. Les connexions déjà enregistrées gardent DH 20 et marchent comme avant.
  - L'import FortiClient (`.conf`) reprend les algorithmes du fichier.
  - Le journal indique les algorithmes utilisés à chaque connexion.
- **Mise à jour directe dans l'application** (version portable Windows) : quand une nouvelle version existe, l'application propose de l'installer. Si tu acceptes, elle télécharge la version portable depuis GitHub, vérifie son empreinte SHA-256 (`SHA256SUMS.txt`), la version du programme et la signature de `wintun.dll`, remplace ses fichiers (retour en arrière en cas d'échec), coupe proprement les connexions VPN et redémarre. Version installée et Linux : le bouton ouvre la page de la Release, comme avant.

### Corrigé
- **Fenêtre de connexion plus haute que l'écran** sur les portables ([#1](https://github.com/ikev2-tools/ikev2-fortigate-client/issues/1)) : les champs défilent, les boutons Annuler / Enregistrer restent toujours visibles en bas.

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
