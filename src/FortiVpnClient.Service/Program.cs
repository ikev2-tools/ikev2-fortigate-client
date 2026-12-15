using System.ServiceProcess;
using FortiVpnClient.Core.Ipc;
using FortiVpnClient.Core.Updates;
using FortiVpnClient.Service;
using FortiVpnClient.Core.Localization;

// Normalement lancé par Windows en tant que service.
// Développement : « FortiVpnClient.Service.exe --console » dans un terminal administrateur
// (accepte alors n'importe quel client, pour pouvoir lancer l'appli depuis artifacts\).
// Mise à jour : « --apply-update … » (assistant lancé par le service lui-même, voir UpdateHelper).
if (args.Length > 0 && args[0] == InstalledUpdate.ApplyArgument)
    return UpdateHelper.Run(args);

if (args.Contains("--console"))
{
    var host = new VpnHost(trustedClientPath: null, echo: Console.WriteLine);
    host.Start();
    Console.WriteLine(Loc.T("Moteur en mode console. Entrée pour arrêter.", "Engine in console mode. Press Enter to stop."));
    Console.ReadLine();
    await host.StopAsync();
}
else
{
    ServiceBase.Run(new VpnWindowsService());
}
return 0;
