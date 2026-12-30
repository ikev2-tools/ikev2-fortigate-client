using Avalonia;
using Avalonia.Media;
using Avalonia.Styling;
using FortiVpnClient.App.Settings;
using FortiVpnClient.Core.Theming;

namespace FortiVpnClient.Desktop.Themes;

// Les 3 thèmes, mêmes couleurs que l'application Windows. Les couleurs sont des ressources nommées
// (DynamicResource) : les remplacer recolore toute l'interface sans la recréer.
public static class Palettes
{
    private sealed record Palette(
        string Rose, string RoseDark, string RoseDeep, string RoseLight, string RoseMist, string Blush, string Sidebar,
        string Card, string CardBorder, string Ink, string InkSoft, string Disabled, string StateOff, string StateBusy,
        string StateOn, string ErrorBack, string ErrorBorder, string WarnBack, string WarnBorder,
        string GradientFrom, string GradientTo, string Shadow, string Surface, string ItemHover, ThemeVariant Variant);

    private static readonly Palette Pink = new(
        "#E0457B", "#C2185B", "#9E1450", "#F8BBD0", "#FDECF2", "#FFF6F9", "#FCE4EC",
        "#FFFFFF", "#F6D3E0", "#3B1F2B", "#8A6575", "#D9C3CC", "#C9AEBB", "#F0A23B",
        "#2EAD78", "#FDECEC", "#D9534F", "#FFF4E0", "#E09A2B",
        "#F06292", "#D81B60", "#1FC2185B", "#FFFFFF", "#FFF0F5", ThemeVariant.Light);

    private static readonly Palette Dark = new(
        "#F06292", "#F48FB1", "#F8BBD0", "#5C3546", "#3A2932", "#1C181B", "#241E22",
        "#2A2428", "#3B3237", "#F2E8ED", "#B4A0AA", "#5A4B53", "#7A6871", "#F0A23B",
        "#34C38A", "#3B2023", "#E57373", "#3A2F1C", "#E5A54A",
        "#F06292", "#C2185B", "#59000000", "#332B30", "#30282D", ThemeVariant.Dark);

    private static readonly Palette Light = new(
        "#2F6FEB", "#1F5BD1", "#1A4BAF", "#C3D5FA", "#EAF1FE", "#F4F6F9", "#EBEEF3",
        "#FFFFFF", "#DFE4EB", "#1F2933", "#667383", "#C5CCD6", "#AEB6C2", "#F0A23B",
        "#2EAD78", "#FDECEC", "#D9534F", "#FFF4E0", "#E09A2B",
        "#4C8DF6", "#2457D6", "#141F2933", "#FFFFFF", "#F1F4F8", ThemeVariant.Light);

    // Madras : palette chaude (rouge créole, fond crème). La barre latérale reçoit en plus un motif à
    // carreaux dessiné (MadrasPattern) ; ici, seules les couleurs sont posées.
    private static readonly Palette Madras = new(
        "#C1272D", "#9E1B20", "#6E1216", "#F4C9A8", "#FBEFE2", "#FFF9F0", "#FBEFD9",
        "#FFFFFF", "#ECD9BD", "#2B1D14", "#8A6F55", "#D8C7B0", "#C9AE8F", "#F0A23B",
        "#2EAD78", "#FDECEC", "#D9534F", "#FFF4E0", "#E09A2B",
        "#E63946", "#F77F00", "#22402A1A", "#FFFFFF", "#FBEFE2", ThemeVariant.Light);

    // Thème choisi dans les préférences (Personnalisé : couleurs enregistrées)
    public static void Apply(Application app, UserSettings settings)
    {
        // Le thème Madras n'est proposé et affiché que pendant la saison du carnaval (Épiphanie →
        // mercredi des Cendres), déterminée par la date. Hors saison, on retombe sur le thème par défaut
        // même si « Madras » reste enregistré dans les préférences (il réapparaîtra au prochain carnaval).
        var theme = settings.Theme;
        if (theme == AppTheme.Madras && !CarnivalSeason.IsActive(System.DateTime.Now)) theme = AppTheme.Pink;

        if (theme == AppTheme.Custom) ApplyCustom(app, settings.BuildCustomPalette());
        else Apply(app, theme);

        // Carnaval : par-dessus le thème choisi, on ne remplace QUE l'accent (magenta vif + dégradé),
        // en gardant le fond, le texte et les cartes du thème pour rester lisible. Hors saison / désactivé,
        // le simple Apply ci-dessus a déjà rétabli l'accent du thème.
        if (settings.CarnivalActive(System.DateTime.Now)) ApplyCarnival(app);
    }

    // Recolore uniquement les clés d'accent avec la palette du carnaval (partagée avec l'app Windows).
    private static void ApplyCarnival(Application app)
    {
        var r = app.Resources;
        r["Rose"] = new SolidColorBrush(Color.Parse(CarnivalColors.Accent));
        r["RoseDark"] = new SolidColorBrush(Color.Parse(CarnivalColors.AccentDark));
        r["RoseDeep"] = new SolidColorBrush(Color.Parse(CarnivalColors.AccentDeep));
        r["RoseGradient"] = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
            EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
            GradientStops =
            {
                new GradientStop(Color.Parse(CarnivalColors.GradientFrom), 0),
                new GradientStop(Color.Parse(CarnivalColors.GradientMid), 0.5),
                new GradientStop(Color.Parse(CarnivalColors.GradientTo), 1)
            }
        };
    }

    // Thème « Personnalisé » : palette calculée (CustomPalette, mêmes clés)
    public static void ApplyCustom(Application app, CustomPalette p)
    {
        var r = app.Resources;
        foreach (var key in CustomPalette.BrushKeys)
            r[key] = new SolidColorBrush(ToColor(p[key]));
        r["MadrasCard"] = new SolidColorBrush(Colors.Transparent);         // cartes madras : thème personnalisé → aucune
        r["MadrasCardBorder"] = new SolidColorBrush(Colors.Transparent);
        r["MadrasPanel"] = new SolidColorBrush(Colors.Transparent);
        r["RoseGradient"] = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
            EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
            GradientStops = { new GradientStop(ToColor(p.GradientFrom), 0), new GradientStop(ToColor(p.GradientTo), 1) }
        };
        byte alpha = (byte)Math.Round(Math.Clamp(p.ShadowOpacity, 0, 1) * 255);
        r["SoftShadow"] = new BoxShadows(new BoxShadow
        {
            OffsetX = 0, OffsetY = 2, Blur = 18, Spread = 0,
            Color = Color.FromArgb(alpha, p.ShadowColor.R, p.ShadowColor.G, p.ShadowColor.B)
        });
        app.RequestedThemeVariant = p.IsDark ? ThemeVariant.Dark : ThemeVariant.Light;
    }

    public static Color ToColor(ThemeColor c) => Color.FromRgb(c.R, c.G, c.B);

    public static void Apply(Application app, AppTheme theme)
    {
        var p = theme switch { AppTheme.Dark => Dark, AppTheme.Light => Light, AppTheme.Madras => Madras, _ => Pink };
        var r = app.Resources;
        void Brush(string key, string color) => r[key] = new SolidColorBrush(Color.Parse(color));

        Brush("Rose", p.Rose); Brush("RoseDark", p.RoseDark); Brush("RoseDeep", p.RoseDeep);
        Brush("RoseLight", p.RoseLight); Brush("RoseMist", p.RoseMist); Brush("Blush", p.Blush);
        Brush("Sidebar", p.Sidebar); Brush("Card", p.Card); Brush("CardBorder", p.CardBorder);
        Brush("Ink", p.Ink); Brush("InkSoft", p.InkSoft); Brush("Disabled", p.Disabled);
        Brush("StateOff", p.StateOff); Brush("StateBusy", p.StateBusy); Brush("StateOn", p.StateOn);
        Brush("ErrorBack", p.ErrorBack); Brush("ErrorBorder", p.ErrorBorder);
        Brush("WarnBack", p.WarnBack); Brush("WarnBorder", p.WarnBorder);
        Brush("Surface", p.Surface); Brush("ItemHover", p.ItemHover); Brush("OnAccent", "#FFFFFF");

        // Madras : le fond de la barre latérale est un tissu à carreaux ; le contenu (logo, connexions,
        // réglages) est posé dans des cartes encadrées pour rester lisible et net. Transparent (donc sans
        // effet) pour les autres thèmes.
        bool madras = theme == AppTheme.Madras;
        r["MadrasCard"] = new SolidColorBrush(madras ? Color.Parse("#F7FFFCF4") : Colors.Transparent);
        r["MadrasCardBorder"] = new SolidColorBrush(madras ? Color.Parse("#B34A3526") : Colors.Transparent);
        // Bloc des connexions : un seul grand encadré translucide (laisse voir le madras au travers)
        r["MadrasPanel"] = new SolidColorBrush(madras ? Color.Parse("#D9FFFDF6") : Colors.Transparent);

        r["RoseGradient"] = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
            EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
            GradientStops = { new GradientStop(Color.Parse(p.GradientFrom), 0), new GradientStop(Color.Parse(p.GradientTo), 1) }
        };
        r["SoftShadow"] = BoxShadows.Parse($"0 2 18 0 {p.Shadow}");

        // Contrôles standard (zones de saisie, menus) dans la même variante claire / sombre
        app.RequestedThemeVariant = p.Variant;
    }
}
