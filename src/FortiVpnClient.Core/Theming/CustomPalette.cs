using System.Globalization;

namespace FortiVpnClient.Core.Theming;

// Couleur opaque (#RRGGBB), sans dépendance à WPF ni à Avalonia : partagée par les deux interfaces.
public readonly record struct ThemeColor(byte R, byte G, byte B)
{
    public static readonly ThemeColor White = new(255, 255, 255);
    public static readonly ThemeColor Black = new(0, 0, 0);

    public string Hex => $"#{R:X2}{G:X2}{B:X2}";

    public override string ToString() => Hex;

    // « #RGB », « #RRGGBB », avec ou sans « # », espaces autour tolérés ; rien d'autre (pas de transparence)
    public static bool TryParse(string? text, out ThemeColor color)
    {
        color = default;
        if (text is null) return false;
        var s = text.Trim();
        if (s.StartsWith('#')) s = s[1..];
        if (s.Length is not (3 or 6) || !s.All(Uri.IsHexDigit)) return false;
        if (s.Length == 3) s = string.Concat(s.Select(c => new string(c, 2)));
        int v = int.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        color = new ThemeColor((byte)(v >> 16), (byte)(v >> 8), (byte)v);
        return true;
    }

    public static ThemeColor Parse(string text) =>
        TryParse(text, out var c) ? c : throw new FormatException($"Couleur invalide : « {text} »");

    // Luminance relative (WCAG 2.x)
    public double Luminance
    {
        get
        {
            static double Lin(byte v)
            {
                double c = v / 255.0;
                return c <= 0.03928 ? c / 12.92 : Math.Pow((c + 0.055) / 1.055, 2.4);
            }
            return 0.2126 * Lin(R) + 0.7152 * Lin(G) + 0.0722 * Lin(B);
        }
    }

    // Rapport de contraste WCAG (1 à 21)
    public static double Contrast(ThemeColor a, ThemeColor b)
    {
        double la = a.Luminance, lb = b.Luminance;
        return (Math.Max(la, lb) + 0.05) / (Math.Min(la, lb) + 0.05);
    }

    public Hsl ToHsl()
    {
        double r = R / 255.0, g = G / 255.0, b = B / 255.0;
        double max = Math.Max(r, Math.Max(g, b)), min = Math.Min(r, Math.Min(g, b));
        double l = (max + min) / 2, d = max - min;
        if (d < 1e-9) return new Hsl(0, 0, l);
        double s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
        double h = max == r ? (g - b) / d + (g < b ? 6 : 0)
                 : max == g ? (b - r) / d + 2
                 : (r - g) / d + 4;
        return new Hsl(h * 60, s, l);
    }
}

// Teinte (0-360), saturation et luminosité (0-1)
public readonly record struct Hsl(double H, double S, double L)
{
    public Hsl WithL(double l) => this with { L = Math.Clamp(l, 0, 1) };
    public Hsl WithS(double s) => this with { S = Math.Clamp(s, 0, 1) };

    public ThemeColor ToColor()
    {
        double s = Math.Clamp(S, 0, 1), l = Math.Clamp(L, 0, 1), h = ((H % 360) + 360) % 360 / 360;
        if (s < 1e-9) { byte v = To255(l); return new ThemeColor(v, v, v); }
        double q = l < 0.5 ? l * (1 + s) : l + s - l * s, p = 2 * l - q;
        return new ThemeColor(To255(Hue(p, q, h + 1.0 / 3)), To255(Hue(p, q, h)), To255(Hue(p, q, h - 1.0 / 3)));

        static double Hue(double p, double q, double t)
        {
            if (t < 0) t += 1;
            if (t > 1) t -= 1;
            return t < 1.0 / 6 ? p + (q - p) * 6 * t
                 : t < 0.5 ? q
                 : t < 2.0 / 3 ? p + (q - p) * (2.0 / 3 - t) * 6
                 : p;
        }
        static byte To255(double v) => (byte)Math.Round(Math.Clamp(v, 0, 1) * 255);
    }
}

// Thème « Personnalisé » : toute la palette (mêmes clés que Palette.Pink.xaml) calculée à partir
//  - d'une couleur d'accent,
//  - d'une base claire ou sombre,
//  - d'une teinte de fond facultative (sinon fonds neutres, à peine teintés par l'accent).
// Lisibilité garantie : texte principal ≥ 4,5:1 sur les fonds, texte sur l'accent ≥ 3:1 (luminosité ajustée si besoin).
public sealed class CustomPalette
{
    public const string DefaultAccent = "#7C4DFF";

    // Pastilles proposées dans la fenêtre « Couleurs »
    public static IReadOnlyList<string> PresetAccents { get; } = new[]
    {
        "#E0457B", "#E5484D", "#F76B15", "#E2A400", "#30A46C",
        "#12A594", "#0090FF", "#3E63DD", "#7C4DFF", "#5B6B7F"
    };

    public static IReadOnlyList<string> PresetTints { get; } = new[]
    {
        "#F4C6D6", "#F5D9C3", "#F2E6B8", "#CDE8D6", "#C7E6E8", "#C9D8F5", "#DCD0F5"
    };

    // Brosses unies (SolidColorBrush) : mêmes clés que les palettes existantes
    public static IReadOnlyList<string> BrushKeys { get; } = new[]
    {
        "Rose", "RoseDark", "RoseDeep", "RoseLight", "RoseMist", "Blush", "Sidebar", "Card", "CardBorder",
        "Ink", "InkSoft", "Disabled", "StateOff", "StateBusy", "StateOn", "ErrorBack", "ErrorBorder",
        "WarnBack", "WarnBorder", "Surface", "ItemHover", "OnAccent"
    };

    // Couleurs (Color) de Palette.Pink.xaml : clé → brosse dont elles reprennent la couleur
    public static IReadOnlyDictionary<string, string> ColorKeys { get; } = new Dictionary<string, string>
    {
        ["RoseColor"] = "Rose", ["RoseDarkColor"] = "RoseDark", ["RoseDeepColor"] = "RoseDeep", ["RoseLightColor"] = "RoseLight"
    };

    // Clés non unies : dégradé (GradientFrom → GradientTo) et ombre (ShadowColor, ShadowOpacity)
    public const string GradientKey = "RoseGradient";
    public const string ShadowKey = "SoftShadow";

    public bool IsDark { get; }
    public IReadOnlyDictionary<string, ThemeColor> Brushes { get; }
    public ThemeColor GradientFrom { get; }
    public ThemeColor GradientTo { get; }
    public ThemeColor ShadowColor { get; }
    public double ShadowOpacity { get; }

    public ThemeColor this[string key] => Brushes[key];

    private CustomPalette(bool dark, Dictionary<string, ThemeColor> brushes, ThemeColor from, ThemeColor to,
        ThemeColor shadow, double shadowOpacity)
    {
        IsDark = dark;
        Brushes = brushes;
        GradientFrom = from;
        GradientTo = to;
        ShadowColor = shadow;
        ShadowOpacity = shadowOpacity;
    }

    // Texte posé sur l'accent : blanc (comme les thèmes intégrés) tant qu'il atteint 3:1, sinon presque noir
    public static readonly ThemeColor DarkOnAccent = new(0x1A, 0x1A, 0x1A);

    public static CustomPalette Build(ThemeColor accent, bool dark, ThemeColor? tint = null)
    {
        var a = accent.ToHsl();
        double h = a.H, s = a.S;

        // ---- fonds : teinte choisie (saturation plafonnée), sinon gris à peine teinté par l'accent
        var bgBase = tint is { } t ? t.ToHsl() : new Hsl(h, 0, 0);
        double bh = bgBase.H;
        double bs = tint is null ? (dark ? 0.08 : 0.18) : Math.Min(bgBase.S, dark ? 0.35 : 0.75);
        if (tint is { } && bgBase.S < 0.02) bs = 0;   // teinte grise : fonds gris

        Hsl Bg(double l, double satFactor = 1) => new(bh, bs * satFactor, l);
        ThemeColor blush, sidebar, card, cardBorder, surface, itemHover;
        if (dark)
        {
            blush = Bg(0.095).ToColor();
            sidebar = Bg(0.125).ToColor();
            card = Bg(0.15).ToColor();
            surface = Bg(0.185).ToColor();
            itemHover = Bg(0.175).ToColor();
            cardBorder = Bg(0.225).ToColor();
        }
        else
        {
            blush = Bg(0.972).ToColor();
            sidebar = Bg(0.935).ToColor();
            card = tint is null ? ThemeColor.White : Bg(0.995).ToColor();
            surface = card;
            itemHover = Bg(0.955).ToColor();
            cardBorder = Bg(0.87, 0.8).ToColor();
        }
        var backgrounds = new[] { blush, sidebar, card, surface };

        // ---- textes : contraste ≥ 4,5:1 sur tous les fonds
        var ink = Adjust(new Hsl(bh, dark ? 0.2 : 0.25, dark ? 0.93 : 0.17), 4.5, lighten: dark, backgrounds);
        var inkSoft = Adjust(new Hsl(bh, dark ? 0.1 : 0.14, dark ? 0.70 : 0.42), 4.5, lighten: dark, backgrounds);

        // ---- accent : bien visible sur le fond (un accent trop pâle est assombri, trop sombre éclairci)
        var rose = Adjust(a, dark ? 2.5 : 2.0, lighten: dark, blush, card);
        var roseC = rose.ToColor();
        var onAccent = ThemeColor.Contrast(ThemeColor.White, roseC) >= 3.0 ? ThemeColor.White
            : ThemeColor.Contrast(ThemeColor.White, roseC) >= ThemeColor.Contrast(DarkOnAccent, roseC) ? ThemeColor.White
            : DarkOnAccent;
        bool lightText = onAccent == ThemeColor.White;

        // Dégradé des boutons principaux : le texte y reste lisible d'un bout à l'autre
        var gradFrom = Adjust(rose.WithL(rose.L + (dark ? 0.05 : 0.06)), 3.0, lighten: !lightText, onAccent).ToColor();
        var gradTo = Adjust(rose.WithL(rose.L - (dark ? 0.10 : 0.07)), 3.0, lighten: !lightText, onAccent).ToColor();

        double ms = Math.Min(s, dark ? 0.3 : 0.8);
        var roseMist = new Hsl(h, ms, dark ? 0.20 : 0.955).ToColor();
        var roseLight = new Hsl(h, Math.Min(s, dark ? 0.35 : 0.75), dark ? 0.30 : 0.86).ToColor();

        // Survol (texte des boutons icônes) et accent foncé (titres) : lisibles sur les fonds
        var roseDark = Adjust(rose.WithL(rose.L + (dark ? 0.08 : -0.09)), 3.0, lighten: dark,
            card, sidebar, surface, roseMist).ToColor();
        var roseDeep = Adjust(dark ? new Hsl(h, Math.Min(s, 0.85), Math.Max(rose.L + 0.2, 0.80)) : rose.WithL(rose.L - 0.18),
            4.5, lighten: dark, blush, sidebar, card, surface, roseMist).ToColor();

        var disabled = new Hsl(bh, dark ? 0.08 : 0.15, dark ? 0.33 : 0.80).ToColor();
        var stateOff = new Hsl(bh, dark ? 0.07 : 0.12, dark ? 0.45 : 0.72).ToColor();

        // Couleurs de sens (vert = connecté, ambre = en cours, rouge = erreur) : celles des thèmes Sombre / Clair
        var b = new Dictionary<string, ThemeColor>
        {
            ["Rose"] = roseC,
            ["RoseDark"] = roseDark,
            ["RoseDeep"] = roseDeep,
            ["RoseLight"] = roseLight,
            ["RoseMist"] = roseMist,
            ["Blush"] = blush,
            ["Sidebar"] = sidebar,
            ["Card"] = card,
            ["CardBorder"] = cardBorder,
            ["Ink"] = ink.ToColor(),
            ["InkSoft"] = inkSoft.ToColor(),
            ["Disabled"] = disabled,
            ["StateOff"] = stateOff,
            ["StateBusy"] = ThemeColor.Parse("#F0A23B"),
            ["StateOn"] = ThemeColor.Parse(dark ? "#34C38A" : "#2EAD78"),
            ["ErrorBack"] = ThemeColor.Parse(dark ? "#3B2023" : "#FDECEC"),
            ["ErrorBorder"] = ThemeColor.Parse(dark ? "#E57373" : "#D9534F"),
            ["WarnBack"] = ThemeColor.Parse(dark ? "#3A2F1C" : "#FFF4E0"),
            ["WarnBorder"] = ThemeColor.Parse(dark ? "#E5A54A" : "#E09A2B"),
            ["Surface"] = surface,
            ["ItemHover"] = itemHover,
            ["OnAccent"] = onAccent
        };

        return new CustomPalette(dark, b, gradFrom, gradTo,
            dark ? ThemeColor.Black : roseDark, dark ? 0.35 : 0.12);
    }

    // Réglages enregistrés (textes) → palette ; valeurs invalides : accent par défaut, pas de teinte
    public static CustomPalette FromSettings(string? accent, bool dark, string? tint) =>
        Build(ThemeColor.TryParse(accent, out var a) ? a : ThemeColor.Parse(DefaultAccent), dark,
            ThemeColor.TryParse(tint, out var t) ? t : null);

    // Éclaircit ou assombrit jusqu'au contraste demandé avec chacune des couleurs données
    private static Hsl Adjust(Hsl c, double min, bool lighten, params ThemeColor[] against)
    {
        for (int i = 0; i <= 100; i++)
        {
            var rgb = c.ToColor();
            if (against.All(x => ThemeColor.Contrast(rgb, x) >= min)) return c;
            if (lighten ? c.L >= 1 : c.L <= 0) break;
            c = c.WithL(c.L + (lighten ? 0.01 : -0.01));
        }
        return c;
    }
}
