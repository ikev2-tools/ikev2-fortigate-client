using System;
using System.Runtime.InteropServices;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Tunnel;

// Interface virtuelle WinTun : lecture et écriture de paquets IP bruts
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class TunAdapter : ITunDevice
{
    // GUID fixe par emplacement : Windows retrouve le même adaptateur d'un lancement à l'autre
    // (emplacement 0 = l'adaptateur historique « FortiVpnClient »)
    private static readonly Guid BaseGuid = new("8F3C2A10-5B7E-4C1D-9A62-3E7F1B0D4C21");
    private const uint RingCapacity = 0x400000;   // 4 Mo, puissance de 2 entre 128 Ko et 64 Mo
    public const int MaxSlots = 16;

    // Emplacements pris dans ce processus : une connexion = un adaptateur
    private static readonly bool[] UsedSlots = new bool[MaxSlots];

    private IntPtr _adapter;
    private IntPtr _session;
    private int _slot = -1;

    public string Name { get; }

    public static string SlotName(int slot) =>
        slot == 0 ? NetworkConfigurator.AdapterName : $"{NetworkConfigurator.AdapterName} {slot + 1}";

    private static Guid SlotGuid(int slot)
    {
        byte[] b = BaseGuid.ToByteArray();
        b[15] = (byte)(b[15] + slot);
        return new Guid(b);
    }

    // Premier emplacement libre : FortiVpnClient, FortiVpnClient 2, FortiVpnClient 3...
    public static TunAdapter OpenFreeSlot()
    {
        WintunLoader.EnsureLoaded();   // signature WireGuard vérifiée avant tout chargement de wintun.dll
        int slot;
        lock (UsedSlots)
        {
            slot = Array.IndexOf(UsedSlots, false);
            if (slot < 0)
                throw new InvalidOperationException(Loc.T($"Trop de connexions simultanées (maximum {MaxSlots}).",
                                                          $"Too many simultaneous connections (maximum {MaxSlots})."));
            UsedSlots[slot] = true;
        }
        try
        {
            return new TunAdapter(SlotName(slot), SlotGuid(slot)) { _slot = slot };
        }
        catch
        {
            lock (UsedSlots) UsedSlots[slot] = false;
            throw;
        }
    }

    private TunAdapter(string name, Guid guid)
    {
        Name = name;
        _adapter = WintunNative.WintunCreateAdapter(name, "FortiVpnClient", ref guid);
        if (_adapter == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            throw new InvalidOperationException(Loc.T(
                $"Création de l'adaptateur impossible (erreur Windows {err}). Lance l'appli en administrateur.",
                $"Cannot create the adapter (Windows error {err}). Run the app as administrator."));
        }

        _session = WintunNative.WintunStartSession(_adapter, RingCapacity);
        if (_session == IntPtr.Zero)
        {
            WintunNative.WintunCloseAdapter(_adapter);
            throw new InvalidOperationException(Loc.T("Démarrage de la session WinTun impossible.", "Cannot start the WinTun session."));
        }
    }

    // Événement signalé quand un paquet est disponible
    public IntPtr ReadEvent => WintunNative.WintunGetReadWaitEvent(_session);

    private const int ErrorNoMoreItems = 259;     // anneau vide : cas normal
    private const int ErrorBufferOverflow = 111;  // anneau d'envoi plein : ce paquet seulement

    // Renvoie le prochain paquet IP sortant (vers le tunnel), ou null s'il n'y en a plus.
    // Toute autre erreur (ERROR_HANDLE_EOF : adaptateur en cours de suppression, ERROR_INVALID_DATA : anneau
    // corrompu...) est fatale : TunDeviceLostException, pour que la session se coupe au lieu de rester muette.
    public byte[]? TryReceive()
    {
        IntPtr p = WintunNative.WintunReceivePacket(_session, out uint size);
        if (p == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            if (err == ErrorNoMoreItems)
                return null;
            throw new TunDeviceLostException(Loc.T($"Lecture WinTun impossible (erreur Windows {err}).",
                                                   $"Cannot read from WinTun (Windows error {err})."));
        }

        try
        {
            byte[] data = new byte[size];
            Marshal.Copy(p, data, 0, (int)size);
            return data;
        }
        finally
        {
            WintunNative.WintunReleaseReceivePacket(_session, p);
        }
    }

    // Attend un paquet sortant au plus timeoutMs (réveil par l'événement de lecture WinTun)
    public byte[]? Receive(int timeoutMs)
    {
        byte[]? p = TryReceive();
        if (p is not null) return p;
        WaitForSingleObject(ReadEvent, (uint)Math.Max(0, timeoutMs));
        return TryReceive();
    }

    [DllImport("kernel32.dll")]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    // Injecte un paquet IP entrant (venu du tunnel) dans la pile Windows
    public void Send(ReadOnlySpan<byte> packet)
    {
        IntPtr p = WintunNative.WintunAllocateSendPacket(_session, (uint)packet.Length);
        if (p == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            if (err == ErrorBufferOverflow)
                throw new InvalidOperationException(Loc.T("Anneau d'envoi plein : paquet ignoré.", "Send ring full: packet dropped."));
            throw new TunDeviceLostException(Loc.T($"Écriture WinTun impossible (erreur Windows {err}).",
                                                   $"Cannot write to WinTun (Windows error {err})."));
        }

        Marshal.Copy(packet.ToArray(), 0, p, packet.Length);
        WintunNative.WintunSendPacket(_session, p);
    }

    public void Dispose()
    {
        if (_session != IntPtr.Zero)
        {
            WintunNative.WintunEndSession(_session);
            _session = IntPtr.Zero;
        }
        if (_adapter != IntPtr.Zero)
        {
            WintunNative.WintunCloseAdapter(_adapter);
            _adapter = IntPtr.Zero;
        }
        if (_slot >= 0)
        {
            lock (UsedSlots) UsedSlots[_slot] = false;
            _slot = -1;
        }
    }
}