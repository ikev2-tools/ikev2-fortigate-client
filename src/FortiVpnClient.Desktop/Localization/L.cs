using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using FortiVpnClient.App.Localization;

namespace FortiVpnClient.Desktop.Localization;

// Texte traduit d'un contrôle : <TextBlock l:L.Key="Connect"/>, <Button l:L.Tip="StatusTip"/>.
// Mêmes textes que l'application Windows (Tr). Tout est remis à jour au changement de langue.
public sealed class L : AvaloniaObject
{
    public static readonly AttachedProperty<string?> KeyProperty =
        AvaloniaProperty.RegisterAttached<L, Control, string?>("Key");

    public static readonly AttachedProperty<string?> TipProperty =
        AvaloniaProperty.RegisterAttached<L, Control, string?>("Tip");

    public static readonly AttachedProperty<string?> WatermarkProperty =
        AvaloniaProperty.RegisterAttached<L, TextBox, string?>("Watermark");

    private static readonly List<WeakReference<Control>> Tracked = new();

    static L()
    {
        KeyProperty.Changed.AddClassHandler<Control>((c, _) => Track(c));
        TipProperty.Changed.AddClassHandler<Control>((c, _) => Track(c));
        WatermarkProperty.Changed.AddClassHandler<TextBox>((c, _) => Track(c));
        Tr.I.PropertyChanged += (_, _) => RefreshAll();
    }

    public static string? GetKey(Control c) => c.GetValue(KeyProperty);
    public static void SetKey(Control c, string? v) => c.SetValue(KeyProperty, v);
    public static string? GetTip(Control c) => c.GetValue(TipProperty);
    public static void SetTip(Control c, string? v) => c.SetValue(TipProperty, v);
    public static string? GetWatermark(TextBox c) => c.GetValue(WatermarkProperty);
    public static void SetWatermark(TextBox c, string? v) => c.SetValue(WatermarkProperty, v);

    private static void Track(Control c)
    {
        lock (Tracked)
        {
            if (!Tracked.Any(w => w.TryGetTarget(out var t) && ReferenceEquals(t, c)))
                Tracked.Add(new WeakReference<Control>(c));
        }
        Apply(c);
    }

    private static void RefreshAll()
    {
        List<Control> alive;
        lock (Tracked)
        {
            Tracked.RemoveAll(w => !w.TryGetTarget(out _));
            alive = Tracked.Select(w => w.TryGetTarget(out var t) ? t : null).OfType<Control>().ToList();
        }
        foreach (var c in alive) Apply(c);
    }

    private static void Apply(Control c)
    {
        if (GetKey(c) is { } key)
        {
            string text = Tr.T(key);
            switch (c)
            {
                case TextBlock tb: tb.Text = text; break;
                case HeaderedContentControl h: h.Header = text; break;
                case ContentControl cc: cc.Content = text; break;
            }
        }
        if (GetTip(c) is { } tip)
            ToolTip.SetTip(c, Tr.T(tip));
        if (c is TextBox box && GetWatermark(box) is { } wm)
            box.Watermark = Tr.T(wm);
    }
}
