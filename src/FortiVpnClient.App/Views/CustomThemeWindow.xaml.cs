using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using FortiVpnClient.App.Settings;
using FortiVpnClient.App.Themes;
using FortiVpnClient.Core.Theming;

namespace FortiVpnClient.App.Views;

// Fenêtre « Couleurs » du thème personnalisé : accent (pastilles ou code), base claire / sombre, teinte du fond.
// Chaque changement valide s'applique tout de suite à toute l'application ; « Annuler » (ou la croix) rétablit
// le thème d'avant, « Enregistrer » garde le thème personnalisé.
public partial class CustomThemeWindow : Window
{
    private readonly App _app;

    private string _accent;
    private bool _dark;
    private string? _tint;
    private bool _saved;
    private bool _syncing;

    private readonly List<(Button Button, string Hex)> _accentButtons = new();
    private readonly List<(Button Button, string Hex)> _tintButtons = new();

    public CustomThemeWindow(App app)
    {
        _app = app;
        InitializeComponent();

        var s = app.Settings;
        _accent = ThemeColor.TryParse(s.CustomAccent, out var a) ? a.Hex : CustomPalette.DefaultAccent;
        _dark = s.CustomDarkBase;
        _tint = ThemeColor.TryParse(s.CustomTint, out var t) ? t.Hex : null;

        foreach (var hex in CustomPalette.PresetAccents)
            _accentButtons.Add((AddSwatch(AccentSwatches, hex, () => PickAccent(hex)), hex));
        foreach (var hex in CustomPalette.PresetTints)
            _tintButtons.Add((AddSwatch(TintSwatches, hex, () => PickTint(hex)), hex));

        SyncBoxes();
        Apply();
        Closed += (_, _) => { if (!_saved) Restore(); };
    }

    private Button AddSwatch(Panel panel, string hex, Action pick)
    {
        var b = new Button
        {
            Style = (Style)FindResource("ColorSwatch"),
            Background = new SolidColorBrush(CustomThemeResources.ToColor(ThemeColor.Parse(hex))),
            ToolTip = hex
        };
        b.Click += (_, _) => pick();
        panel.Children.Add(b);
        return b;
    }

    // ---------------------------------------------------------------- choix

    private void PickAccent(string hex)
    {
        _accent = hex;
        SyncBoxes();
        Apply();
    }

    private void PickTint(string? hex)
    {
        _tint = hex;
        SyncBoxes();
        Apply();
    }

    private void BaseLight_Click(object sender, RoutedEventArgs e) { _dark = false; Apply(); }
    private void BaseDark_Click(object sender, RoutedEventArgs e) { _dark = true; Apply(); }
    private void TintNone_Click(object sender, RoutedEventArgs e) => PickTint(null);

    // Code saisi : appliqué seulement s'il est valide, sinon signalé
    private void AccentBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_syncing) return;
        bool ok = ThemeColor.TryParse(AccentBox.Text, out var c);
        AccentError.Visibility = ok ? Visibility.Collapsed : Visibility.Visible;
        if (!ok) return;
        _accent = c.Hex;
        Apply();
    }

    private void TintBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_syncing) return;
        string text = TintBox.Text.Trim();
        bool ok = ThemeColor.TryParse(text, out var c);
        TintError.Visibility = ok || text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        if (!ok && text.Length > 0) return;
        _tint = ok ? c.Hex : null;
        Apply();
    }

    private void Reset_Click(object sender, RoutedEventArgs e)
    {
        _accent = CustomPalette.DefaultAccent;
        _dark = false;
        _tint = null;
        SyncBoxes();
        Apply();
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        _saved = true;
        Store();
        _app.ApplyTheme(AppTheme.Custom, save: true);
        Close();
    }

    // ---------------------------------------------------------------- application

    private void Store()
    {
        _app.Settings.CustomAccent = _accent;
        _app.Settings.CustomDarkBase = _dark;
        _app.Settings.CustomTint = _tint;
    }

    // Aperçu seulement : les préférences ne changent qu'à « Enregistrer »
    private void Apply()
    {
        _app.PreviewCustomTheme(_accent, _dark, _tint);
        RefreshSelection();
    }

    // Préférences jamais modifiées pendant l'aperçu : on réaffiche simplement le thème enregistré
    private void Restore() => _app.ApplyTheme(_app.Settings.Theme, save: false);

    private void SyncBoxes()
    {
        _syncing = true;
        AccentBox.Text = _accent;
        TintBox.Text = _tint ?? "";
        AccentError.Visibility = Visibility.Collapsed;
        TintError.Visibility = Visibility.Collapsed;
        _syncing = false;
    }

    // Pastilles choisies entourées, segments actifs en couleur d'accent (couleurs relues après chaque changement)
    private void RefreshSelection()
    {
        var ring = (Brush)FindResource("Ink");
        foreach (var (button, hex) in _accentButtons)
            button.BorderBrush = hex == _accent ? ring : Brushes.Transparent;
        foreach (var (button, hex) in _tintButtons)
            button.BorderBrush = hex == _tint ? ring : Brushes.Transparent;

        Segment(BaseLightButton, !_dark);
        Segment(BaseDarkButton, _dark);
        Segment(TintNoneButton, _tint is null);
    }

    private void Segment(Button button, bool on)
    {
        button.Background = on ? (Brush)FindResource("Rose") : Brushes.Transparent;
        button.Foreground = (Brush)FindResource(on ? "OnAccent" : "InkSoft");
    }
}
