using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Effects;
using FortiVpnClient.Core.Theming;

namespace FortiVpnClient.App.Themes;

// Thème « Personnalisé » : dictionnaire équivalent à Palette.Pink.xaml (mêmes clés, mêmes types),
// rempli avec la palette calculée par CustomPalette.
public static class CustomThemeResources
{
    public static ResourceDictionary Create(CustomPalette p)
    {
        var d = new ResourceDictionary();
        foreach (var (key, brushKey) in CustomPalette.ColorKeys)
            d[key] = ToColor(p[brushKey]);
        foreach (var key in CustomPalette.BrushKeys)
            d[key] = Frozen(new SolidColorBrush(ToColor(p[key])));

        d[CustomPalette.GradientKey] = Frozen(new LinearGradientBrush(ToColor(p.GradientFrom), ToColor(p.GradientTo),
            new Point(0, 0), new Point(1, 1)));
        d[CustomPalette.ShadowKey] = Frozen(new DropShadowEffect
        {
            BlurRadius = 18,
            ShadowDepth = 2,
            Direction = 270,
            Color = ToColor(p.ShadowColor),
            Opacity = p.ShadowOpacity
        });
        return d;
    }

    public static Color ToColor(ThemeColor c) => Color.FromRgb(c.R, c.G, c.B);

    private static T Frozen<T>(T f) where T : Freezable
    {
        f.Freeze();
        return f;
    }
}
