using Avalonia.Media;

namespace FortiVpnClient.Desktop.Themes;

// Icônes dessinées (traits sur une grille 24×24), pour ne dépendre d'aucune police d'icônes :
// la police Segoe de Windows n'existe pas sous Linux.
public static class Icons
{
    public static readonly Geometry Plus = StreamGeometry.Parse("M12 5 L12 19 M5 12 L19 12");
    public static readonly Geometry Pencil = StreamGeometry.Parse("M4 20 L8 19 L19 8 L16 5 L5 16 Z M14 7 L17 10");
    public static readonly Geometry Trash = StreamGeometry.Parse("M4 7 L20 7 M9 7 L9 4 L15 4 L15 7 M6 7 L7 20 L17 20 L18 7 M10 11 L10 16 M14 11 L14 16");
    public static readonly Geometry Power = StreamGeometry.Parse("M7.5 6.5 A7 7 0 1 0 16.5 6.5 M12 3 L12 11");
    public static readonly Geometry LockClosed = StreamGeometry.Parse("M6 11 L18 11 L18 21 L6 21 Z M8.5 11 L8.5 8 A3.5 3.5 0 0 1 15.5 8 L15.5 11");
    public static readonly Geometry LockOpen = StreamGeometry.Parse("M6 11 L18 11 L18 21 L6 21 Z M8.5 11 L8.5 8 A3.5 3.5 0 0 1 15.2 6.6");
    public static readonly Geometry Sync = StreamGeometry.Parse("M20 12 A8 8 0 1 1 17.7 6.3 M20 3 L20 8 L15 8");
    public static readonly Geometry Close = StreamGeometry.Parse("M6 6 L18 18 M18 6 L6 18");
    public static readonly Geometry Warning = StreamGeometry.Parse("M12 3 L22 20 L2 20 Z M12 10 L12 14 M12 17 L12 17.5");
    public static readonly Geometry Error = StreamGeometry.Parse("M12 3 A9 9 0 1 0 12 21 A9 9 0 1 0 12 3 M9 9 L15 15 M15 9 L9 15");
    public static readonly Geometry Shield = StreamGeometry.Parse("M12 3 L19 6 L19 11 C19 16 16 19.5 12 21 C8 19.5 5 16 5 11 L5 6 Z M9 12 L11 14 L15 10");
    public static readonly Geometry Network = StreamGeometry.Parse("M12 3 A9 9 0 1 0 12 21 A9 9 0 1 0 12 3 M3 12 L21 12 M12 3 C15.5 6 15.5 18 12 21 M12 3 C8.5 6 8.5 18 12 21");
    public static readonly Geometry Info = StreamGeometry.Parse("M12 3 A9 9 0 1 0 12 21 A9 9 0 1 0 12 3 M12 11 L12 16 M12 8 L12 8.5");
    public static readonly Geometry Flask = StreamGeometry.Parse("M9 3 L15 3 M10 3 L10 9 L5 19 L19 19 L14 9 L14 3");
    public static readonly Geometry Erase = StreamGeometry.Parse("M4 20 L20 20 M7 16 L15 8 L19 12 L13 18 L9 18 Z");
    public static readonly Geometry ArrowUp = StreamGeometry.Parse("M12 19 L12 5 M6 11 L12 5 L18 11");
    public static readonly Geometry ArrowDown = StreamGeometry.Parse("M12 5 L12 19 M6 13 L12 19 L18 13");
    public static readonly Geometry Clock = StreamGeometry.Parse("M12 3 A9 9 0 1 0 12 21 A9 9 0 1 0 12 3 M12 7 L12 12 L15 14");
    public static readonly Geometry Import = StreamGeometry.Parse("M12 3 L12 14 M8 10 L12 14 L16 10 M5 18 L5 20 L19 20 L19 18");
    public static readonly Geometry Check = StreamGeometry.Parse("M5 12.5 L10 17 L19 7.5");
    public static readonly Geometry ShieldSmall = StreamGeometry.Parse("M12 3 L19 6 L19 11 C19 16 16 19.5 12 21 C8 19.5 5 16 5 11 L5 6 Z");
    public static readonly Geometry Dot =StreamGeometry.Parse("M12 9 A3 3 0 1 0 12 15 A3 3 0 1 0 12 9 Z");
    // Palette de peintre (fenêtre « Couleurs ») : contour et trois godets
    public static readonly Geometry Palette = StreamGeometry.Parse("M12 3 C6.5 3 3 7 3 12 C3 17 7 21 12 21 C13.5 21 14 20 13.5 18.8 C13 17.5 13.8 16.5 15.2 16.5 L17 16.5 C19.5 16.5 21 15 21 12.5 C21 7.2 17 3 12 3 Z M8 11 L8 11.5 M11 7.5 L11 8 M15.5 8.5 L15.5 9");
    public static readonly Geometry Export =StreamGeometry.Parse("M12 15 L12 4 M8 8 L12 4 L16 8 M5 18 L5 20 L19 20 L19 18");
}
