using System;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Tunnel;

// Interface réseau virtuelle du tunnel : paquets IP bruts dans les deux sens
public interface ITunDevice : IDisposable
{
    string Name { get; }

    // Prochain paquet IP sortant (vers le tunnel), ou null si rien n'arrive pendant timeoutMs
    byte[]? Receive(int timeoutMs);

    // Injecte un paquet IP entrant (venu du tunnel) dans la pile réseau du système
    void Send(ReadOnlySpan<byte> packet);
}

// Interface du tunnel inutilisable (supprimée, session WinTun terminée, anneau corrompu) : erreur FATALE pour la
// session, à distinguer d'un paquet refusé (InvalidOperationException : anneau plein, ce paquet seulement)
public sealed class TunDeviceLostException : System.IO.IOException
{
    public TunDeviceLostException(string message) : base(message) { }
}

public static class TunDevice
{
    // Une interface par connexion :
    //  - Windows : adaptateurs WinTun « FortiVpnClient », « FortiVpnClient 2 »... (premier emplacement libre) ;
    //  - Linux : « fortivpn0 », « fortivpn1 »... (numéro libre choisi par le noyau).
    public static ITunDevice Open()
    {
        if (OperatingSystem.IsWindows()) return TunAdapter.OpenFreeSlot();
        if (OperatingSystem.IsLinux()) return new LinuxTun(NetworkConfigurator.LinuxDevicePattern);
        throw new PlatformNotSupportedException(Loc.T("Système non pris en charge : Windows ou Linux uniquement.",
                                                      "Unsupported system: Windows or Linux only."));
    }
}
