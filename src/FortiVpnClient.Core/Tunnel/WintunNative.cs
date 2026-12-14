using System;
using System.Runtime.InteropServices;

namespace FortiVpnClient.Core.Tunnel;

// Signatures de wintun.dll (API publique de WireGuard). Résolues vers le module vérifié et chargé par
// WintunLoader.EnsureLoaded (à appeler avant tout appel ci-dessous).
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
internal static class WintunNative
{
    internal const string Dll = "wintun.dll";

    [DllImport(Dll, SetLastError = true, CharSet = CharSet.Unicode)]
    internal static extern IntPtr WintunCreateAdapter(string name, string tunnelType, ref Guid requestedGuid);

    [DllImport(Dll, SetLastError = true)]
    internal static extern void WintunCloseAdapter(IntPtr adapter);

    [DllImport(Dll, SetLastError = true)]
    internal static extern IntPtr WintunStartSession(IntPtr adapter, uint capacity);

    [DllImport(Dll, SetLastError = true)]
    internal static extern void WintunEndSession(IntPtr session);

    [DllImport(Dll, SetLastError = true)]
    internal static extern IntPtr WintunGetReadWaitEvent(IntPtr session);

    [DllImport(Dll, SetLastError = true)]
    internal static extern IntPtr WintunReceivePacket(IntPtr session, out uint packetSize);

    [DllImport(Dll, SetLastError = true)]
    internal static extern void WintunReleaseReceivePacket(IntPtr session, IntPtr packet);

    [DllImport(Dll, SetLastError = true)]
    internal static extern IntPtr WintunAllocateSendPacket(IntPtr session, uint packetSize);

    [DllImport(Dll, SetLastError = true)]
    internal static extern void WintunSendPacket(IntPtr session, IntPtr packet);
}