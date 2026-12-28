using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using FortiVpnClient.Core.Theming;

namespace FortiVpnClient.App.Settings;

// Custom : couleurs choisies par l'utilisateur (CustomAccent, CustomDarkBase, CustomTint)
public enum AppTheme { Pink, Dark, Light, Custom, Madras }

// Mode carnaval (confettis + couleurs vives). Auto : actif tout seul pendant la saison du carnaval
// (Épiphanie → mercredi des Cendres) ; On / Off : forcé par le bouton de l'interface.
public enum CarnivalMode { Auto, On, Off }

// Préférences de l'utilisateur (langue, thème, mises à jour). Aucun secret ni aucune donnée de connexion :
// fichier simple dans %AppData%\FortiVpnClient\settings.json.
public sealed class UserSettings
{
    public string Language { get; set; } = "fr";
    public AppTheme Theme { get; set; } = AppTheme.Pink;

    // Thème « Personnalisé » (absents d'un ancien fichier : accent violet, base claire, pas de teinte).
    // Couleurs en « #RRGGBB » ; une valeur invalide est remplacée par la valeur par défaut à l'affichage.
    public string CustomAccent { get; set; } = CustomPalette.DefaultAccent;
    public bool CustomDarkBase { get; set; }
    public string? CustomTint { get; set; }

    public CustomPalette BuildCustomPalette() => CustomPalette.FromSettings(CustomAccent, CustomDarkBase, CustomTint);

    // Mode carnaval choisi (Auto par défaut : suit les dates du carnaval).
    public CarnivalMode Carnival { get; set; } = CarnivalMode.Auto;

    // Le carnaval doit-il être affiché maintenant (confettis + couleurs) ?
    public bool CarnivalActive(DateTime now) => Carnival switch
    {
        CarnivalMode.On => true,
        CarnivalMode.Off => false,
        _ => CarnivalSeason.IsActive(now)
    };

    // Vérification automatique des mises à jour (au démarrage puis toutes les 24 h). Absent d'un ancien fichier : activée.
    public bool CheckForUpdates { get; set; } = true;

    // Dernière version déjà signalée par une notification (« 1.3.0 ») : pas de rappel toutes les 24 h
    public string? LastNotifiedVersion { get; set; }

    // Thème écrit en toutes lettres (« Dark ») : fichier lisible et modifiable à la main
    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private static string FilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "FortiVpnClient", "settings.json");

    public static UserSettings Load()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                var s = JsonSerializer.Deserialize<UserSettings>(File.ReadAllText(FilePath), Json);
                if (s is not null && Enum.IsDefined(s.Theme)) return s;
            }
        }
        catch (Exception) { /* fichier illisible : valeurs par défaut */ }
        return new UserSettings();
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(this, Json));
        }
        catch (Exception) { /* préférence non enregistrée : sans gravité */ }
    }
}
