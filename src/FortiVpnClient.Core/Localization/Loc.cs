namespace FortiVpnClient.Core.Localization;

public enum UiLanguage { Fr, En }

// Langue des messages destinés à l'utilisateur (diagnostics, états, alertes).
// Les deux textes sont écrits côte à côte dans le code : Loc.T("français", "English").
// Le service prend la langue envoyée par l'application avec chaque commande.
public static class Loc
{
    private static volatile int _language = (int)UiLanguage.Fr;

    public static UiLanguage Language
    {
        get => (UiLanguage)_language;
        set => _language = (int)value;
    }

    public static bool IsEnglish => Language == UiLanguage.En;

    public static string T(string fr, string en) => IsEnglish ? en : fr;

    public static string Code => IsEnglish ? "en" : "fr";

    public static UiLanguage Parse(string? code) =>
        string.Equals(code, "en", StringComparison.OrdinalIgnoreCase) ? UiLanguage.En : UiLanguage.Fr;
}
