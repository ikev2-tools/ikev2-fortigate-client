using System;

namespace FortiVpnClient.Core.Theming;

// Saison du carnaval : de l'Épiphanie (6 janvier) au mercredi des Cendres (le jour où l'on brûle le roi
// du carnaval). Le mercredi des Cendres tombe 46 jours avant Pâques, donc la date change chaque année :
// elle est calculée ici, aucune date n'est écrite en dur. Sert à activer tout seul le mode carnaval.
public static class CarnivalSeason
{
    // Le mode carnaval est actif de l'Épiphanie au mercredi des Cendres inclus (toujours dans les premiers
    // mois de l'année civile, jamais à cheval sur deux années).
    public static bool IsActive(DateTime now)
    {
        var day = now.Date;
        var start = new DateTime(day.Year, 1, 6);              // Épiphanie
        var end = AshWednesday(day.Year);                      // mercredi des Cendres
        return day >= start && day <= end;
    }

    // Mercredi des Cendres = dimanche de Pâques - 46 jours.
    public static DateTime AshWednesday(int year) => EasterSunday(year).AddDays(-46);

    // Dimanche de Pâques (calendrier grégorien) : algorithme « anonyme » de Gauss / Meeus.
    public static DateTime EasterSunday(int year)
    {
        int a = year % 19;
        int b = year / 100;
        int c = year % 100;
        int d = b / 4;
        int e = b % 4;
        int f = (b + 8) / 25;
        int g = (b - f + 1) / 3;
        int h = (19 * a + b - d - g + 15) % 30;
        int i = c / 4;
        int k = c % 4;
        int l = (32 + 2 * e + 2 * i - h - k) % 7;
        int m = (a + 11 * h + 22 * l) / 451;
        int month = (h + l - 7 * m + 114) / 31;
        int day = ((h + l - 7 * m + 114) % 31) + 1;
        return new DateTime(year, month, day);
    }
}

// Couleurs du carnaval, partagées par les deux interfaces (Windows et Linux) pour un rendu identique.
// Accent vif pour recolorer la marque ; palette multicolore (madras) pour les confettis.
public static class CarnivalColors
{
    // Accent (recolore le logo, le bouton principal, les liens, par-dessus le thème choisi)
    public const string Accent = "#F72585";       // magenta vif
    public const string AccentDark = "#B5179E";
    public const string AccentDeep = "#7209B7";   // violet (titres, nom de l'app)
    public const string GradientFrom = "#F72585";
    public const string GradientMid = "#7209B7";
    public const string GradientTo = "#4361EE";

    // Confettis : couleurs tirées au hasard pour chaque pièce.
    public static readonly string[] Confetti =
    {
        "#E63946", "#F77F00", "#FFD60A", "#06D6A0",
        "#118AB2", "#F72585", "#7209B7", "#4CC9F0",
    };
}
