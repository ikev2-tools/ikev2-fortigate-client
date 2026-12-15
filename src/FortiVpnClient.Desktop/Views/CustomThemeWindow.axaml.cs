using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using FortiVpnClient.App.Settings;
using FortiVpnClient.Core.Theming;
using FortiVpnClient.Desktop.Themes;

namespace FortiVpnClient.Desktop.Views;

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

    // Constructeur requis par le concepteur XAML
    public CustomThemeWindow() : this((App)Avalonia.Application.Current!) { }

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

        AccentBox.TextChanged += AccentBox_TextChanged;
        TintBox.TextChanged += TintBox_TextChanged;

        SyncBoxes();
        Apply();
        Closed += (_, _) => { if (!_saved) Restore(); };
    }

    private static Button AddSwatch(Panel panel, string hex, Action pick)
    {
        var b = new Button { Background = new SolidColorBrush(Palettes.ToColor(ThemeColor.Parse(hex))) };
        b.Classes.Add("colorchip");
        ToolTip.SetTip(b, hex);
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

    private void BaseLight_Click(object? sender, RoutedEventArgs e) { _dark = false; Apply(); }
    private void BaseDark_Click(object? sender, RoutedEventArgs e) { _dark = true; Apply(); }
    private void TintNone_Click(object? sender, RoutedEventArgs e) => PickTint(null);

    // Code saisi : appliqué seulement s'il est valide, sinon signalé
    private void AccentBox_TextChanged(object? sender, TextChangedEventArgs e)
    {
        if (_syncing) return;
        bool ok = ThemeColor.TryParse(AccentBox.Text, out var c);
        AccentError.IsVisible = !ok;
        if (!ok) return;
        _accent = c.Hex;
        Apply();
    }

    private void TintBox_TextChanged(object? sender, TextChangedEventArgs e)
    {
        if (_syncing) return;
        string text = (TintBox.Text ?? "").Trim();
        bool ok = ThemeColor.TryParse(text, out var c);
        TintError.IsVisible = !ok && text.Length > 0;
        if (!ok && text.Length > 0) return;
        _tint = ok ? c.Hex : null;
        Apply();
    }

    private void Reset_Click(object? sender, RoutedEventArgs e)
    {
        _accent = CustomPalette.DefaultAccent;
        _dark = false;
        _tint = null;
        SyncBoxes();
        Apply();
    }

    private void Cancel_Click(object? sender, RoutedEventArgs e) => Close();

    private void Save_Click(object? sender, RoutedEventArgs e)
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
        AccentError.IsVisible = false;
        TintError.IsVisible = false;
        _syncing = false;
    }

    // Pastilles choisies entourées, segments actifs en couleur d'accent
    private void RefreshSelection()
    {
        foreach (var (button, hex) in _accentButtons)
            button.Classes.Set("on", hex == _accent);
        foreach (var (button, hex) in _tintButtons)
            button.Classes.Set("on", hex == _tint);
        BaseLightButton.Classes.Set("on", !_dark);
        BaseDarkButton.Classes.Set("on", _dark);
        TintNoneButton.Classes.Set("on", _tint is null);
    }
}
