# Changelog

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions [SemVer](https://semver.org/lang/fr/).

## [1.6.0] - 2026-12-30

### Changé
- **Le thème « Madras » est désormais saisonnier : il n'apparaît que pendant la période du carnaval** (de l'Épiphanie au mercredi des Cendres, calculée d'après la date), comme la neige de Noël ou les confettis du carnaval. Hors de cette période, sa pastille disparaît du sélecteur de thème et le fond à carreaux ne s'affiche pas ; si « Madras » était le thème enregistré, l'application retombe proprement sur le thème par défaut (il réapparaîtra tout seul au prochain carnaval). Le thème lui-même (palette chaude + carreaux + cartes) est inchangé. Corrige la 1.5.9, où le Madras était proposé toute l'année.

## [1.5.9] - 2026-12-28

### Ajouté
- **Nouveau thème « Madras »** (Windows et Linux) : une palette chaude (rouge créole, fond crème) et un **fond à carreaux madras** tissé dans la barre latérale (jaune d'or, rouge, vert, orange, à bandes irrégulières). Pour rester lisible et net, le contenu est posé sur des **cartes encadrées** — logo, barre des connexions, réglages — et la liste des connexions est regroupée dans **un seul bloc translucide** qui laisse voir le tissu au travers. Se choisit comme les autres thèmes, via une nouvelle pastille dans le sélecteur de thème. Les autres thèmes sont inchangés.

## [1.5.8] - 2026-12-28

### Changé
- **Linux : les membres du groupe `fortivpn` peuvent modifier et supprimer les connexions partagées**, sans passer par `sudo` (issue #4). Jusqu'ici, une connexion « partagée » (sans propriétaire — typiquement créée en ligne de commande par root) ne pouvait être gérée que par un administrateur, ce qui bloquait les utilisateurs du groupe. Le socket du service n'étant déjà joignable que par root et le groupe `fortivpn` (droits `660`, pair revérifié), l'appartenance à ce groupe est la frontière de confiance : en être membre suffit désormais pour gérer les connexions partagées. Une connexion partagée modifiée **reste partagée** (son propriétaire ne change pas). Les connexions appartenant à un autre compte restent, elles, invisibles et intouchables. Windows est inchangé (coffre par utilisateur).

## [1.5.7] - 2026-12-28

### Corrigé
- **Linux : explication quand « Modifier » et « Supprimer » sont grisés.** Une connexion partagée entre les comptes de l'ordinateur (sans propriétaire) ne peut être modifiée ou supprimée que par un administrateur — c'est voulu. Mais les boutons étaient grisés sans un mot d'explication visible, ce qui laissait l'utilisateur bloqué sans comprendre pourquoi (issue #4). Une note apparaît désormais sous les boutons avec la raison et la commande à lancer en administrateur (`sudo fortivpn edit "<nom>"`). Les autorisations n'ont pas changé : aucun nouveau droit accordé.

## [1.5.6] - 2026-12-28

### Ajouté
- **Mode carnaval** : pendant la saison du carnaval, l'application se met aux couleurs de la fête — des confettis multicolores tombent et tournent sur la fenêtre principale, et le logo, le nom et le bouton principal passent en couleurs vives (le fond et le texte restent inchangés pour la lisibilité). Windows et Linux.
  - **Automatique aux bonnes dates** : actif de l'Épiphanie (6 janvier) au mercredi des Cendres. Ces dates sont calculées chaque année (elles suivent Pâques), donc le carnaval s'allume et s'éteint tout seul.
  - **Bouton activer / désactiver** : un bouton apparaît pendant la saison pour couper ou remettre le carnaval à la main. Le choix est mémorisé.
  - Discret et léger : confettis non cliquables, animation en pause quand la fenêtre est cachée.

## [1.5.5] - 2026-12-28

### Ajouté
- **Flocons de Noël** : une petite chute de neige décorative tombe sur la fenêtre principale (Windows et Linux). Elle s'affiche en décembre seulement et disparaît toute seule le 1er janvier. Discrète, non cliquable, et mise en pause quand la fenêtre est réduite ou cachée pour ne rien consommer.

## [1.5.4] - 2026-12-22

### Sécurité
- **Mises à jour signées** : les publications sont maintenant signées avec une clé gardée hors ligne sur le poste du mainteneur, jamais sur GitHub. Le fichier `SHA256SUMS.txt.sig` signe `SHA256SUMS.txt` (ECDSA P-256).
  - La mise à jour intégrée (version portable et service Windows de la version installée) vérifie cette signature avec la clé publique intégrée à l'application, avant d'utiliser la moindre empreinte.
  - Signature absente ou invalide : la mise à jour est refusée avec un message qui renvoie vers la page de la publication. Il n'y a jamais de repli sur une publication non signée. Un compte GitHub piraté ne peut donc plus faire installer une fausse version avec les droits Système.
  - Vérification à la main possible avec `openssl` (clé publique et commandes dans le README).
- **« Test IKE »** : il vérifie maintenant l'empreinte du FortiGate avant d'envoyer la réponse liée au mot de passe, comme une vraie connexion. Un faux FortiGate connaissant la PSK ne peut plus en tirer de quoi attaquer le mot de passe. Un simple test n'enregistre jamais l'empreinte d'un nouveau serveur.
- **Paquets entrants** : un filtre commun à la connexion et au test refuse les adresses source réservées (0/8, 127/8, 169.254/16, multicast…) et, en tunnel complet, les adresses du réseau local du PC.
- **Réseau local** : une adresse de tunnel attribuée à l'intérieur du réseau local du PC est refusée. Une route qui couvre la passerelle ou un serveur DNS local est signalée par un avertissement.
- **Interface du tunnel perdue** : si l'interface virtuelle disparaît pendant la connexion, l'application le détecte et se déconnecte, au lieu de rester « Connecté » pendant que le trafic sort en clair.
- **Messages IKE rejoués** : un ancien message renvoyé par un tiers ne fait plus croire que le FortiGate répond encore.
- **Tunnel complet** : le message précise qu'il ne concerne que l'IPv4. Sous Linux tout le DNS passe par le VPN (`~.`), sous Windows le DNS du VPN est prioritaire. Un avertissement s'affiche si le DNS risque de sortir hors du tunnel.
- **Service et démon** : un client qui ne lit plus ses messages ne bloque plus les autres utilisateurs (file bornée, déconnexion au bout de 5 s). Limites contre l'engorgement : un test toutes les 30 s pour les non-administrateurs, 50 connexions par utilisateur, journal des refus limité.
- **Mises à jour de la version installée** : les fichiers temporaires sont préparés dans un dossier protégé, et le nettoyage au démarrage ne supprime plus que des dossiers créés par le système, sans jamais suivre de lien.
- **Connexions partagées (Linux)** : un mot de passe enregistré n'est jamais envoyé avec une PSK saisie par un autre utilisateur.
- **Linux** : `sudo fortivpn connect <nom>` choisit d'abord la connexion partagée et refuse les noms ambigus ; `fortivpn list` affiche l'ID et le propriétaire. Les exports `.fvpn` sont lisibles par leur seul propriétaire et ne suivent pas les liens. Les fichiers de verrou sont protégés.
- **Noms de connexion** : caractères de contrôle et d'inversion de sens refusés, longueurs limitées.
- **Changement de serveur ou d'identifiant** : les anciens secrets sont effacés avant d'enregistrer la nouvelle cible.
- **Empreintes des FortiGate** : une erreur de lecture passagère n'efface plus les empreintes des autres connexions, et une copie `.bak` est gardée. Un échec d'enregistrement de l'empreinte est affiché comme un problème.

### Corrigé
- **Connexion impossible avec certains mots de passe** (environ 1 sur 65 000) : le DES de .NET refusait une clé « faible » dans le calcul MSCHAPv2.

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
