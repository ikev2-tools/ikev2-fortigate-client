using FortiVpnClient.Core.Ipc;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Desktop.ViewModels;

// Données factices pour l'aperçu de développement (--preview) : noms inventés, adresses de documentation
// (RFC 5737), aucune donnée réelle.
internal static class PreviewData
{
    public static DesktopViewModel ViewModel()
    {
        var a = new VpnProfile { Name = "Agence Nord", Server = "vpn.example.com", Identity = "c.martin" };
        var b = new VpnProfile { Name = "Client Sud", Server = "192.0.2.10", Identity = "c.martin", Transport = VpnTransport.Tcp };
        var c = new VpnProfile { Name = "Labo", Server = "198.51.100.7", Identity = "admin" };
        // Connexion importée, pas encore complétée (repère ambre « ! »)
        var d = new VpnProfile { Name = "Client Ouest (importé)", Server = "203.0.113.42", Identity = "" };

        var vm = new DesktopViewModel(preview: true);
        var status = new IpcStatus
        {
            Sessions =
            {
                new IpcSessionStatus
                {
                    ProfileId = a.Id, State = "Connected", ProfileName = a.Name, AssignedIp = "10.0.8.10",
                    Device = "fortivpn0", ConnectedSince = DateTime.Now.AddMinutes(-42).AddSeconds(-17),
                    BytesSent = 3_481_000, BytesReceived = 18_734_000,
                    Description = "Connecté à « Agence Nord »"
                },
                new IpcSessionStatus
                {
                    ProfileId = b.Id, State = "Connecting", ProfileName = b.Name, Description = "Connexion à « Client Sud »…"
                }
            }
        };
        vm.LoadPreview(new[] { a, b, c, d }, status, incomplete: new[] { d.Id }, log: new[]
        {
            "09:43:40  [Client Sud] 🛡 Ce n'est pas le FortiGate habituel (son adresse a changé) : connexion bloquée avant l'envoi du mot de passe",
            "09:43:10  [Client Sud] ✖ Échec à l'étape « contact du FortiGate » : le FortiGate ne répond pas.",
            "09:42:30  [Agence Nord] ⚠ Le réseau 192.0.2.0/24 chevauche ton réseau local.",
            "09:42:00  État : connecté à « Agence Nord »",
            "09:42:00     Envoyés 182 Ko, reçus 1 240 Ko, IP 10.0.8.10",
            "09:41:02  [Agence Nord] ✔ Connecté : routes 10.20.0.0/16 (liste split tunnel du FortiGate)",
            "09:41:01  [Agence Nord] DNS du VPN : 10.20.0.5",
            "09:41:00  [Agence Nord] Interface réseau : fortivpn0",
            "09:40:59  [Agence Nord] Authentifié. IP interne 10.0.8.10",
            "09:40:58  [Agence Nord] Canal : UDP 4500",
        });
        vm.SelectProfile(a.Id);
        return vm;
    }
}
