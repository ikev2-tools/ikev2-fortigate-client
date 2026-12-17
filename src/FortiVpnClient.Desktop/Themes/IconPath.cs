using System;
using Avalonia;
using Path = Avalonia.Controls.Shapes.Path;
using Avalonia.Media;

namespace FortiVpnClient.Desktop.Themes;

// Icône dessinée, centrée dans sa case.
// Avec Stretch="Uniform", Avalonia agrandit le dessin à la taille de la case mais le colle en haut à gauche :
// une icône plus haute que large (cadenas, bouclier) paraît décalée vers la gauche dans une pastille ronde.
// On décale donc le dessin de la moitié de la place restante, dans les deux sens. Mêmes styles qu'un Path.
public class IconPath : Path
{
    protected override Type StyleKeyOverride => typeof(Path);

    protected override Size ArrangeOverride(Size finalSize)
    {
        var size = base.ArrangeOverride(finalSize);
        RenderTransform = CenteringOffset(DefiningGeometry?.Bounds, Stretch, size) is { } o && (o.X != 0 || o.Y != 0)
            ? new TranslateTransform(o.X, o.Y)
            : null;
        return size;
    }

    // Décalage qui centre le dessin agrandi (Stretch="Uniform") dans une case de taille « box »
    internal static Vector? CenteringOffset(Rect? bounds, Stretch stretch, Size box)
    {
        if (stretch != Stretch.Uniform || bounds is not { } b || box.Width <= 0 || box.Height <= 0)
            return null;
        if (b.Width <= 0 || b.Height <= 0)
            return null;   // trait seul : on laisse le comportement d'Avalonia
        double scale = Math.Min(box.Width / b.Width, box.Height / b.Height);
        return new Vector((box.Width - b.Width * scale) / 2, (box.Height - b.Height * scale) / 2);
    }
}
