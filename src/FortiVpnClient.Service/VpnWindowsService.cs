using System.ServiceProcess;
using FortiVpnClient.Core.Ipc;

namespace FortiVpnClient.Service;

public sealed class VpnWindowsService : ServiceBase
{
    public const string Name = "FortiVpnClientService";
    private VpnHost? _host;

    public VpnWindowsService()
    {
        ServiceName = Name;
        CanStop = true;
        CanShutdown = true;
    }

    protected override void OnStart(string[] args)
    {
        // Seul FortiVpnClient.exe installé à côté du service peut le piloter
        _host = new VpnHost(Path.Combine(AppContext.BaseDirectory, "FortiVpnClient.exe"));
        _host.Start();
    }

    // Arrêt du service ou de Windows : déconnexion propre (Delete IKE, adaptateur supprimé)
    protected override void OnStop() => StopHost();
    protected override void OnShutdown() => StopHost();

    private void StopHost()
    {
        RequestAdditionalTime(30_000);
        _host?.StopAsync().Wait(TimeSpan.FromSeconds(25));
        _host = null;
    }
}
