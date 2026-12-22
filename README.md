# FortiVpnClient

An open-source **IKEv2 VPN client for FortiGate** firewalls, for **Windows and Linux**, written in C# / .NET 8.
It connects to a FortiGate IPsec dial-up tunnel using a pre-shared key plus username/password (EAP-MSCHAPv2), without FortiClient.

🇫🇷 [Version française plus bas](#-en-français)

> **Not affiliated with Fortinet.** FortiGate and FortiClient are trademarks of Fortinet, Inc. This project is an independent implementation of the public IKEv2/IPsec standards.

## Features

- **IKEv2** with PSK + EAP-MSCHAPv2. Algorithms chosen per connection: AES-128/192/256-CBC or AES-128/256-GCM, SHA-1/256/384/512, DH groups 14–21, 31 and 32 (default AES-256-CBC / SHA-256 / DH 21; connections created before 1.4.0 keep DH 20)
- **NAT traversal** (UDP 500 → 4500) and **TCP encapsulation** (RFC 9329, FortiGate "IPsec over TCP"), with automatic fallback
- **In-app updates** (Windows portable and installed versions, SHA-256 verified) and **custom colour theme**
- Split tunnelling from the networks granted by the FortiGate (full tunnel when the FortiGate sends no split list), VPN DNS, dead-peer detection, automatic reconnection
- **Several simultaneous connections**, with route-conflict detection
- **Import FortiClient** `.conf` exports, and **export/import** connections as encrypted `.fvpn` files (AES-256-GCM, PBKDF2-SHA256 600 000 iterations)
- Secrets never stored in clear text: Windows Credential Manager, or a root-only vault on Linux
- **Rogue-gateway protection**: the FortiGate's fingerprint (address + signed identity) is remembered after the first successful connection; if it changes, the connection is blocked *before* any password-derived data is sent
- **Attack alerts**: bursts of tampered, replayed or forged packets raise a security alert and a desktop notification
- Visual connection journal (colour-coded success / warning / error / security lines)
- Update notifications: checks GitHub for a newer release at start-up and every 24 h (only the app version is sent; can be turned off in "About"); never downloads or installs anything by itself
- Clear diagnostics explaining *why* a connection failed and what to do
- French and English interface, light / dark themes

## Platforms

| | Windows 10/11 | Linux (x86-64) |
|---|---|---|
| Interface | WPF app + tray icon | Avalonia app + tray icon |
| Engine | Windows service, or portable mode (run as administrator) | `fortivpnd` systemd daemon |
| Command line | — | `sudo fortivpn add / connect / list / export / import …` |
| Network interface | [Wintun](https://www.wintun.net/) | TUN (`/dev/net/tun`) + `iproute2` |
| Packages | installer or portable zip | `.deb`, Arch package, generic tarball |

## FortiGate requirements

Each connection proposes one set of algorithms, chosen in the connection editor ("Encryption" card). The FortiGate dial-up tunnel must allow:

- IKE version 2, authentication **PSK** with **EAP** (user group), mode-config (IP assignment)
- The Phase 1 and Phase 2 algorithms selected in the connection (default **AES-256**, **SHA-256**, **DH group 21**)
- Optionally `ike-tcp-port` / "IPsec over TCP" if UDP is blocked on your networks

## Routing (split tunnel / full tunnel)

After connecting, the routes are chosen in this order:

1. the networks granted by the FortiGate (Phase 2 TSr), if they are precise;
2. otherwise the FortiGate's split-tunnel list (Config Mode);
3. otherwise the connection's "Remote networks", if filled in;
4. otherwise **full tunnel**, like FortiClient: all IPv4 traffic goes through the site (routes `0.0.0.0/1` + `128.0.0.0/1`; the default route is left untouched). The FortiGate's own address keeps a `/32` route through your current gateway, removed on disconnect. Local networks (router, printer) stay reachable. A warning is shown, and the status says "All your traffic goes through the site". A full tunnel is refused while another connection is active, and no other connection can start while it is up. IPv6 traffic is not tunnelled.

To route only some networks, fill in "Remote networks" in the connection.

## Build

Requirements: [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0). Windows is needed to build the Windows app; the Linux build can be produced from Windows or Linux.

```powershell
dotnet build FortiVpnClient.sln -c Release
dotnet test  tests/FortiVpnClient.Tests -c Release
./publish.ps1     # runs the tests, then builds every package into .\dist
```

Project layout:

```
src/FortiVpnClient.Core      IKEv2, ESP, tunnel, profiles, secret vaults, IPC (shared)
src/FortiVpnClient.App       Windows interface (WPF)
src/FortiVpnClient.Service   Windows service
src/FortiVpnClient.Desktop   Linux interface (Avalonia)
src/FortiVpnClient.Cli       Linux command line and daemon (fortivpn / fortivpnd)
tests/FortiVpnClient.Tests   unit tests
packaging/, tools/Packager   Linux packages (.deb, Arch)
tools/ReleaseSigner          release signing (SHA256SUMS.txt.sig, offline key)
```

## Security

- Secrets (PSK, password) never appear in logs, and are wiped from memory after use.
- On Linux the GUI never sees secrets: the root daemon owns the vault and talks to the GUI over a Unix socket restricted to a dedicated group.
- `.fvpn` exports contain secrets, encrypted (AES-256-GCM, PBKDF2-SHA256 600 000 iterations) with a passphrase of at least 12 characters.
- Each connection belongs to the account that created it: other users of the same computer cannot see, export, edit, delete or disconnect it. Changing a connection's server or identity erases its stored secrets.
- The PSK is shared by every user of a FortiGate dial-up tunnel, so anyone who knows it could impersonate the gateway. The client therefore pins the gateway (trust on first use): the fingerprint is only stored after a full connection in which the gateway also proved knowledge of your password (MSCHAPv2 + final AUTH), and a mismatch stops the connection before the MSCHAPv2 exchange. Fingerprints are stored on the engine side (`%ProgramData%\FortiVpnClient`, admins only, ownership and permissions re-checked on every use; `/etc/fortivpnclient`, root only); an unreadable or tampered store blocks the connection. After a legitimate change, use "Trust the new server" (or `sudo fortivpn trust <name>`).
- **Limit of PSK + EAP-MSCHAPv2**: an on-path attacker who knows the PSK *and* answers at the gateway's real address with the same identity passes the pin and receives the MSCHAPv2 response, which can be cracked offline. Only certificate-based gateway authentication closes this gap; use strong passwords meanwhile.
- `wintun.dll` must carry a valid WireGuard LLC signature: it is checked at install time and before every load.

### Signed updates

From version 1.5.4 on, every release's `SHA256SUMS.txt` is signed (ECDSA P-256 / SHA-256) with an offline key kept only on the maintainer's computer, never on GitHub. The signature is the `SHA256SUMS.txt.sig` release asset. The in-app updater (portable app and the Windows service) checks it with the public key built into the app before trusting any checksum. If the signature is missing or invalid, the update is refused. There is no fallback to unsigned releases, so a compromised GitHub account cannot push an update.

Public key (key id `2ab96daf56dd1923`):

```
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETu20J7DV8+lc0k5LpHER5omSQ4Bi
xv1aqC1Rtf0HWoCjF4F16Z7spVa4fr03DwhdmCHK8pNRLyBlnBA5zP6vWA==
-----END PUBLIC KEY-----
```

To check a download by hand, save that key as `fortivpnclient-update.pem` next to `SHA256SUMS.txt`, `SHA256SUMS.txt.sig` and the files you downloaded:

```sh
tail -n 1 SHA256SUMS.txt.sig | base64 -d > SHA256SUMS.txt.der        # the 2nd line is the DER signature, in base64
openssl dgst -sha256 -verify fortivpnclient-update.pem -signature SHA256SUMS.txt.der SHA256SUMS.txt   # "Verified OK"
sha256sum -c --ignore-missing SHA256SUMS.txt
```

From a clone of the repository you can also run `dotnet run --project tools/ReleaseSigner -- verify SHA256SUMS.txt SHA256SUMS.txt.sig`. It checks against the keys built into the app.

Found a vulnerability? Please open a private security advisory on GitHub rather than a public issue.

## License

[MIT](LICENSE). `wintun.dll` is redistributed under its own license (see [LICENSE](LICENSE)).

---

## 🇫🇷 En français

**FortiVpnClient** est un client VPN **IKEv2 pour FortiGate**, libre et gratuit, pour **Windows et Linux**. Il se connecte à un tunnel IPsec « dial-up » d'un FortiGate avec une clé pré-partagée (PSK) et un identifiant/mot de passe (EAP-MSCHAPv2), sans FortiClient.

**Fonctions** : IKEv2 avec algorithmes au choix (AES-CBC ou AES-GCM, SHA-1 à SHA-512, groupes DH 14 à 21, 31 et 32 ; par défaut AES-256 / SHA-256 / DH 21), traversée de NAT et encapsulation TCP (« IPsec over TCP »), split tunnel, DNS du VPN, reconnexion automatique, plusieurs connexions simultanées, import des exports FortiClient (`.conf`), export/import chiffré au format `.fvpn`, secrets jamais stockés en clair, diagnostics compréhensibles, interface en français et en anglais.

**Sécurité** : l'empreinte du FortiGate est mémorisée après la première connexion réussie. S'il change (faux FortiGate, faux Wi-Fi, DNS piégé), la connexion est bloquée **avant** l'envoi du mot de passe. Les paquets falsifiés, rejoués ou usurpés déclenchent une alerte et une notification. Journal visuel en couleurs.

**Routes** : réseaux accordés par le FortiGate s'ils sont précis, sinon sa liste split tunnel, sinon les « Réseaux distants » de la connexion. Sans rien de tout ça, **tunnel complet** comme FortiClient : tout le trafic IPv4 passe par le site (avertissement affiché ; le FortiGate reste joint par ta box, les réseaux locaux restent accessibles, l'IPv6 ne passe pas dans le tunnel). Refusé si une autre connexion est active.

**Côté FortiGate**, la Phase 1 doit être en IKEv2, PSK + EAP, avec les algorithmes choisis dans la connexion (carte « Chiffrement », par défaut AES-256 / SHA-256 / groupe DH 21).

**Compiler** : installer le SDK .NET 8, puis lancer `./publish.ps1`. Les tests sont exécutés, puis tous les paquets sont produits dans `dist\` : installeur et zip portable pour Windows, `.deb`, paquet Arch et archive pour Linux.

Projet indépendant, sans lien avec Fortinet. Licence MIT.
