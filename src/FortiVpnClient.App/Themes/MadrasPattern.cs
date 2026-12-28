using System.Windows;
using System.Windows.Media;
using FortiVpnClient.Core.Theming;

namespace FortiVpnClient.App.Themes;

// Motif « madras » (tissu créole à carreaux) dessiné en fond de la barre latérale pour le thème Madras.
// La séquence de bandes (MadrasColors.Stripes) est posée à la verticale (chaîne, opaque) puis à l'horizontale
// (trame, translucide à WeftAlpha) : aux croisements les couleurs se mélangent -> l'aspect tissé. Non interactif.
// Même rendu que la version Avalonia (FortiVpnClient.Desktop.Themes.MadrasPattern).
public sealed class MadrasPattern : FrameworkElement
{
    private static readonly (string Color, double Width)[] S = MadrasColors.Stripes;
    private static readonly Brush[] Warp = BuildWarp();   // bandes verticales, opaques
    private static readonly Brush[] Weft = BuildWeft();   // bandes horizontales, translucides

    private static Brush[] BuildWarp()
    {
        var a = new Brush[S.Length];
        for (int i = 0; i < S.Length; i++)
            a[i] = Frozen(new SolidColorBrush(Parse(S[i].Color)));
        return a;
    }

    private static Brush[] BuildWeft()
    {
        var a = new Brush[S.Length];
        for (int i = 0; i < S.Length; i++)
        {
            var c = Parse(S[i].Color);
            a[i] = Frozen(new SolidColorBrush(Color.FromArgb(MadrasColors.WeftAlpha, c.R, c.G, c.B)));
        }
        return a;
    }

    private static Color Parse(string hex) => (Color)ColorConverter.ConvertFromString(hex);

    private static Brush Frozen(SolidColorBrush b) { b.Freeze(); return b; }

    public MadrasPattern()
    {
        IsHitTestVisible = false;
        ClipToBounds = true;
    }

    // Redessine quand la barre latérale change de taille
    protected override void OnRenderSizeChanged(SizeChangedInfo sizeInfo)
    {
        base.OnRenderSizeChanged(sizeInfo);
        InvalidateVisual();
    }

    protected override void OnRender(DrawingContext ctx)
    {
        double w = ActualWidth, h = ActualHeight;
        if (w <= 0 || h <= 0) return;

        // Chaîne : bandes verticales opaques
        double x = 0;
        for (int i = 0; x < w; i++)
        {
            double wd = S[i % S.Length].Width;
            ctx.DrawRectangle(Warp[i % S.Length], null, new Rect(x, 0, wd + 0.5, h));
            x += wd;
        }

        // Trame : mêmes bandes, horizontales et translucides (le tissage apparaît aux croisements)
        double y = 0;
        for (int j = 0; y < h; j++)
        {
            double wd = S[j % S.Length].Width;
            ctx.DrawRectangle(Weft[j % S.Length], null, new Rect(0, y, w, wd + 0.5));
            y += wd;
        }
    }
}
