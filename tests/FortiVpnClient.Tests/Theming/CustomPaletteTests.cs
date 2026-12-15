using System.Xml.Linq;
using FortiVpnClient.Core.Theming;

namespace FortiVpnClient.Tests.Theming;

public class CustomPaletteTests
{
    private static readonly ThemeColor[] SampleAccents = CustomPalette.PresetAccents.Select(ThemeColor.Parse)
        .Concat(new[] { "#000000", "#FFFFFF", "#FFFF00", "#00FFFF", "#808080", "#000080", "#FFC0CB", "#0B0B0B", "#F5F5F5" }.Select(ThemeColor.Parse))
        .ToArray();

    // Accents et teintes au hasard (graine fixe : résultat reproductible)
    private static IEnumerable<(ThemeColor Accent, ThemeColor? Tint)> RandomCases(int count)
    {
        var rng = new Random(20261215);
        ThemeColor Next() => new((byte)rng.Next(256), (byte)rng.Next(256), (byte)rng.Next(256));
        for (int i = 0; i < count; i++)
            yield return (Next(), rng.Next(3) == 0 ? null : Next());
    }

    private static IEnumerable<(ThemeColor Accent, ThemeColor? Tint)> AllCases() =>
        SampleAccents.Select(a => (a, (ThemeColor?)null))
            .Concat(SampleAccents.Select(a => (a, (ThemeColor?)ThemeColor.Parse("#C9D8F5"))))
            .Concat(RandomCases(1500));

    // ---------------------------------------------------------------- lecture des codes couleur

    [Theory]
    [InlineData("#7C4DFF", "#7C4DFF")]
    [InlineData("7c4dff", "#7C4DFF")]
    [InlineData("  #abc ", "#AABBCC")]
    [InlineData("F00", "#FF0000")]
    [InlineData("#000", "#000000")]
    [InlineData("#FFFFFF", "#FFFFFF")]
    public void Code_couleur_valide(string text, string expected)
    {
        Assert.True(ThemeColor.TryParse(text, out var c));
        Assert.Equal(expected, c.Hex);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("#")]
    [InlineData("#12")]
    [InlineData("#1234")]
    [InlineData("#12345")]
    [InlineData("#1234567")]
    [InlineData("#80FFFFFF")]
    [InlineData("#GGHHII")]
    [InlineData("##123456")]
    [InlineData("rouge")]
    [InlineData("#12 456")]
    [InlineData("0x123456")]
    public void Code_couleur_invalide(string? text)
    {
        Assert.False(ThemeColor.TryParse(text, out _));
        if (text is not null) Assert.Throws<FormatException>(() => ThemeColor.Parse(text));
    }

    [Fact]
    public void Contraste_wcag_de_reference()
    {
        Assert.Equal(21.0, ThemeColor.Contrast(ThemeColor.Black, ThemeColor.White), 2);
        Assert.Equal(1.0, ThemeColor.Contrast(ThemeColor.Parse("#7C4DFF"), ThemeColor.Parse("#7C4DFF")), 6);
        Assert.Equal(4.54, ThemeColor.Contrast(ThemeColor.Parse("#767676"), ThemeColor.White), 2);
    }

    [Fact]
    public void Conversion_hsl_aller_retour()
    {
        foreach (var (c, _) in RandomCases(500))
        {
            var back = c.ToHsl().ToColor();
            Assert.True(Math.Abs(back.R - c.R) <= 1 && Math.Abs(back.G - c.G) <= 1 && Math.Abs(back.B - c.B) <= 1, $"{c} → {back}");
        }
    }

    // ---------------------------------------------------------------- toutes les clés des palettes existantes

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Toutes_les_cles_de_la_palette_rose(bool dark)
    {
        var p = CustomPalette.Build(ThemeColor.Parse(CustomPalette.DefaultAccent), dark);
        Assert.Equal(dark, p.IsDark);

        XNamespace x = "http://schemas.microsoft.com/winfx/2006/xaml";
        var xaml = XDocument.Load(Path.Combine(RepoRoot(), "src", "FortiVpnClient.App", "Themes", "Palette.Pink.xaml"));
        var entries = xaml.Root!.Elements().Select(e => (Kind: e.Name.LocalName, Key: (string?)e.Attribute(x + "Key"))).ToList();
        Assert.NotEmpty(entries);

        foreach (var (kind, key) in entries)
        {
            Assert.NotNull(key);
            switch (kind)
            {
                case "SolidColorBrush": Assert.Contains(key, CustomPalette.BrushKeys); Assert.True(p.Brushes.ContainsKey(key!)); break;
                case "Color": Assert.True(CustomPalette.ColorKeys.ContainsKey(key!), key); break;
                case "LinearGradientBrush": Assert.Equal(CustomPalette.GradientKey, key); break;
                case "DropShadowEffect": Assert.Equal(CustomPalette.ShadowKey, key); break;
                default: Assert.Fail($"Type de ressource inattendu : {kind} ({key})"); break;
            }
        }
        // Et rien de plus que la palette rose
        Assert.Equal(entries.Where(e => e.Kind == "SolidColorBrush").Select(e => e.Key).OrderBy(k => k), CustomPalette.BrushKeys.OrderBy(k => k));
        Assert.Equal(entries.Where(e => e.Kind == "Color").Select(e => e.Key).OrderBy(k => k), CustomPalette.ColorKeys.Keys.OrderBy(k => k));
        Assert.All(CustomPalette.ColorKeys.Values, b => Assert.Contains(b, CustomPalette.BrushKeys));
        Assert.InRange(p.ShadowOpacity, 0.01, 1);
    }

    private static string RepoRoot()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "FortiVpnClient.sln"))) return d.FullName;
        throw new DirectoryNotFoundException("Racine du dépôt introuvable");
    }

    // ---------------------------------------------------------------- lisibilité garantie

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Texte_lisible_sur_les_fonds(bool dark)
    {
        foreach (var (accent, tint) in AllCases())
        {
            var p = CustomPalette.Build(accent, dark, tint);
            string what = $"accent {accent}, teinte {tint?.Hex ?? "aucune"}, {(dark ? "sombre" : "clair")}";
            foreach (var bg in new[] { "Card", "Blush", "Sidebar", "Surface" })
            {
                AssertContrast(p["Ink"], p[bg], 4.5, $"Ink/{bg} ({what})");
                AssertContrast(p["InkSoft"], p[bg], 4.5, $"InkSoft/{bg} ({what})");
                AssertContrast(p["RoseDeep"], p[bg], 4.5, $"RoseDeep/{bg} ({what})");
            }
            AssertContrast(p["RoseDeep"], p["RoseMist"], 4.5, $"RoseDeep/RoseMist ({what})");
            AssertContrast(p["RoseDark"], p["Card"], 3.0, $"RoseDark/Card ({what})");
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Texte_lisible_sur_l_accent(bool dark)
    {
        foreach (var (accent, tint) in AllCases())
        {
            var p = CustomPalette.Build(accent, dark, tint);
            string what = $"accent {accent}, {(dark ? "sombre" : "clair")}";
            Assert.True(p["OnAccent"] == ThemeColor.White || p["OnAccent"] == CustomPalette.DarkOnAccent, what);
            AssertContrast(p["OnAccent"], p["Rose"], 3.0, $"OnAccent/Rose ({what})");
            AssertContrast(p["OnAccent"], p.GradientFrom, 3.0, $"OnAccent/dégradé début ({what})");
            AssertContrast(p["OnAccent"], p.GradientTo, 3.0, $"OnAccent/dégradé fin ({what})");
        }
    }

    [Fact]
    public void Base_claire_et_sombre_bien_distinctes()
    {
        foreach (var (accent, tint) in AllCases().Take(300))
        {
            var light = CustomPalette.Build(accent, false, tint);
            var dark = CustomPalette.Build(accent, true, tint);
            Assert.True(light["Blush"].Luminance > 0.7, $"{accent} clair : {light["Blush"]}");
            Assert.True(dark["Blush"].Luminance < 0.05, $"{accent} sombre : {dark["Blush"]}");
            Assert.True(light["Ink"].Luminance < light["Card"].Luminance);
            Assert.True(dark["Ink"].Luminance > dark["Card"].Luminance);
        }
    }

    [Fact]
    public void Accent_raisonnable_garde_tel_quel_et_couleurs_de_sens_conservees()
    {
        var accent = ThemeColor.Parse("#7C4DFF");
        var light = CustomPalette.Build(accent, false);
        Assert.Equal(accent, light["Rose"]);
        Assert.Equal(ThemeColor.White, light["OnAccent"]);
        Assert.Equal(ThemeColor.Parse("#2EAD78"), light["StateOn"]);
        Assert.Equal(ThemeColor.Parse("#D9534F"), light["ErrorBorder"]);
        Assert.Equal(ThemeColor.Parse("#34C38A"), CustomPalette.Build(accent, true)["StateOn"]);

        // Accent très clair : texte presque noir dessus
        Assert.Equal(CustomPalette.DarkOnAccent, CustomPalette.Build(ThemeColor.Parse("#FFE14D"), true)["OnAccent"]);
    }

    [Fact]
    public void Reglages_invalides_remplaces_par_les_valeurs_par_defaut()
    {
        var p = CustomPalette.FromSettings("pas une couleur", false, "#xyz");
        var expected = CustomPalette.Build(ThemeColor.Parse(CustomPalette.DefaultAccent), false);
        Assert.Equal(expected.Brushes, p.Brushes);
        Assert.Equal(expected.Brushes, CustomPalette.FromSettings(null, false, null).Brushes);
    }

    [Fact]
    public void Pastilles_proposees_valides_et_uniques()
    {
        Assert.Equal(10, CustomPalette.PresetAccents.Count);
        Assert.All(CustomPalette.PresetAccents.Concat(CustomPalette.PresetTints), h => Assert.True(ThemeColor.TryParse(h, out var c) && c.Hex == h));
        Assert.Equal(CustomPalette.PresetAccents.Count, CustomPalette.PresetAccents.Distinct().Count());
        Assert.Contains(CustomPalette.DefaultAccent, CustomPalette.PresetAccents);
    }

    private static void AssertContrast(ThemeColor a, ThemeColor b, double min, string what)
    {
        double c = ThemeColor.Contrast(a, b);
        Assert.True(c >= min, $"{what} : {a} sur {b} = {c:F2} < {min}");
    }
}
