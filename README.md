# FortiVpnClient

An open-source **IKEv2 VPN client for FortiGate** firewalls, for **Windows and Linux**, written in C# / .NET 8.
It connects to a FortiGate IPsec dial-up tunnel using a pre-shared key plus username/password (EAP-MSCHAPv2), without FortiClient.

🇫🇷 [Version française plus bas](#-en-français)

> **Not affiliated with Fortinet.** FortiGate and FortiClient are trademarks of Fortinet, Inc. This project is an independent implementation of the public IKEv2/IPsec standards.

## Features

- **IKEv2** with PSK + EAP-MSCHAPv2, AES-256 / SHA-256 / DH group 20 (ECP-384)
- **NAT traversal** (UDP 500 → 4500) and **TCP encapsulation** (RFC 9329, FortiGate "IPsec over TCP"), with automatic fallback
- Split tunnelling from the networks granted by the FortiGate, VPN DNS, dead-peer detection, automatic reconnection
- **Several simultaneous connections**, with route-conflict detection
- **Import FortiClient** `.conf` exports, and **export/import** connections as encrypted `.fvpn` files (AES-256-GCM, PBKDF2-SHA256 600 000 iterations)
- Secrets never stored in clear text: Windows Credential Manager, or a root-only vault on Linux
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

The client deliberately supports a single, strong proposal. The FortiGate dial-up Phase 1 must allow:

- IKE version 2, authentication **PSK** with **EAP** (user group), mode-config (IP assignment)
- Encryption **AES-256**, integrity **SHA-256**, **DH group 20**
- Optionally `ike-tcp-port` / "IPsec over TCP" if UDP is blocked on your networks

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
```

## Security

- Secrets (PSK, password) never appear in logs, and are wiped from memory after use.
- On Linux the GUI never sees secrets: the root daemon owns the vault and talks to the GUI over a Unix socket restricted to a dedicated group.
- `.fvpn` exports contain secrets, encrypted with the passphrase you choose: keep that passphrase strong.

Found a vulnerability? Please open a private security advisory on GitHub rather than a public issue.

## License

[MIT](LICENSE). `wintun.dll` is redistributed under its own license (see [LICENSE](LICENSE)).

---

## 🇫🇷 En français

**FortiVpnClient** est un client VPN **IKEv2 pour FortiGate**, libre et gratuit, pour **Windows et Linux**. Il se connecte à un tunnel IPsec « dial-up » d'un FortiGate avec une clé pré-partagée (PSK) et un identifiant/mot de passe (EAP-MSCHAPv2), sans FortiClient.

**Fonctions** : IKEv2 (AES-256, SHA-256, DH 20), traversée de NAT et encapsulation TCP (« IPsec over TCP »), split tunnel, DNS du VPN, reconnexion automatique, plusieurs connexions simultanées, import des exports FortiClient (`.conf`), export/import chiffré au format `.fvpn`, secrets jamais stockés en clair, diagnostics compréhensibles, interface en français et en anglais.

**Côté FortiGate**, la Phase 1 doit être en IKEv2, PSK + EAP, avec AES-256 / SHA-256 / groupe DH 20.

**Compiler** : installer le SDK .NET 8, puis lancer `./publish.ps1`. Les tests sont exécutés, puis tous les paquets sont produits dans `dist\` : installeur et zip portable pour Windows, `.deb`, paquet Arch et archive pour Linux.

Projet indépendant, sans lien avec Fortinet. Licence MIT.
