namespace FortiVpnClient.Core.Theming;

// Couleurs et trame du motif « madras » (tissu créole à carreaux), partagées par les deux interfaces pour un
// rendu identique. Vrai madras : couleurs franches (jaune d'or, rouge, vert, orange) et bandes de largeurs
// IRRÉGULIÈRES, séparées de fines lignes blanches. Le motif se dessine en posant la même séquence de bandes
// à la verticale (opaque) puis à l'horizontale (translucide) : là où deux bandes se croisent, les couleurs se
// mélangent → l'aspect tissé, avec des carrés pleins sur la diagonale (même couleur sur même couleur).
public static class MadrasColors
{
    // Opacité des bandes horizontales (la trame), posées par-dessus les verticales (la chaîne) pour le tissage
    public const byte WeftAlpha = 0x9A;

    // Fines lignes blanches entre les bandes (typiques du madras)
    public const string Line = "#FFFFFF";

    // Séquence de bandes (couleur, largeur en px), répétée. Largeurs volontairement inégales : c'est ce qui
    // donne l'allure d'un vrai madras plutôt qu'un damier régulier. Même séquence en chaîne et en trame.
    public static readonly (string Color, double Width)[] Stripes =
    {
        ("#F4C020", 24),   // jaune d'or (dominante)
        ("#CE1B2E", 8),    // rouge
        ("#138A47", 17),   // vert
        ("#FFFFFF", 3),    // liseré blanc
        ("#EC7A1C", 10),   // orange
        ("#CE1B2E", 6),    // rouge
        ("#F4C020", 15),   // jaune d'or
        ("#138A47", 7),    // vert
        ("#FFFFFF", 3),    // liseré blanc
        ("#EC7A1C", 8),    // orange
    };
}
