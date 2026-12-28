using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using FortiVpnClient.Core.Theming;

namespace FortiVpnClient.Desktop.Themes;

// Motif « madras » (tissu créole à carreaux) dessiné en fond de la barre latérale pour le thème Madras.
// La séquence de bandes (MadrasColors.Stripes) est posée à la verticale (chaîne, opaque) puis à l'horizontale
// (trame, translucide) : aux croisements les couleurs se mélangent → l'aspect tissé. Non interactif.
public sealed class MadrasPattern : Control
{
    private static readonly (string Color, double Width)[] S = MadrasColors.Stripes;
    private static readonly IBrush[] Warp = S.Select(s => (IBrush)new SolidColorBrush(Color.Parse(s.Color))).ToArray();
    private static readonly IBrush[] Weft = S.Select(s =>
    {
        var c = Color.Parse(s.Color);
        return (IBrush)new SolidColorBrush(Color.FromArgb(MadrasColors.WeftAlpha, c.R, c.G, c.B));
    }).ToArray();

    static MadrasPattern() => AffectsRender<MadrasPattern>(BoundsProperty);

    public MadrasPattern()
    {
        IsHitTestVisible = false;
        ClipToBounds = true;
    }

    public override void Render(DrawingContext ctx)
    {
        double w = Bounds.Width, h = Bounds.Height;
        if (w <= 0 || h <= 0) return;

        // Chaîne : bandes verticales opaques
        double x = 0;
        for (int i = 0; x < w; i++)
        {
            double wd = S[i % S.Length].Width;
            ctx.FillRectangle(Warp[i % S.Length], new Rect(x, 0, wd + 0.5, h));
            x += wd;
        }

        // Trame : mêmes bandes, horizontales et translucides (le tissage apparaît aux croisements)
        double y = 0;
        for (int j = 0; y < h; j++)
        {
            double wd = S[j % S.Length].Width;
            ctx.FillRectangle(Weft[j % S.Length], new Rect(0, y, w, wd + 0.5));
            y += wd;
        }
    }
}
