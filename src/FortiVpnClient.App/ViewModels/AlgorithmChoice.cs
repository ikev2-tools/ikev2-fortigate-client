using FortiVpnClient.App.Localization;
using FortiVpnClient.Core.Ike;

namespace FortiVpnClient.App.ViewModels;

// Un choix d'algorithme dans une liste déroulante de l'éditeur (Windows et Linux) : la valeur et son texte.
// Le texte est rendu par ToString(), donc aucun modèle d'élément n'est nécessaire.
public sealed class AlgorithmChoice<T> where T : struct, Enum
{
    public AlgorithmChoice(T value, string text)
    {
        Value = value;
        Text = text;
    }

    public T Value { get; }
    public string Text { get; }

    public override string ToString() => Text;
}

public static class AlgorithmChoices
{
    // Suffixe des algorithmes faibles (SHA-1, DH 14), gardés pour les vieux FortiGate
    private static string Weak(bool weak) => weak ? Tr.T("NotRecommended") : "";

    public static List<AlgorithmChoice<EncryptionAlgorithm>> Encryptions() =>
        CryptoAlgorithms.Encryptions.Select(e => new AlgorithmChoice<EncryptionAlgorithm>(e, CryptoAlgorithms.Name(e))).ToList();

    public static List<AlgorithmChoice<IntegrityAlgorithm>> Hashes() =>
        CryptoAlgorithms.Hashes.Select(h => new AlgorithmChoice<IntegrityAlgorithm>(h, CryptoAlgorithms.Name(h) + Weak(CryptoAlgorithms.IsWeak(h)))).ToList();

    public static List<AlgorithmChoice<DhGroup>> Groups() =>
        CryptoAlgorithms.Groups.Select(g => new AlgorithmChoice<DhGroup>(g, CryptoAlgorithms.Name(g) + Weak(CryptoAlgorithms.IsWeak(g)))).ToList();

    // Position de « value » dans la liste ; le premier élément (valeur par défaut) si elle n'y est pas
    public static int IndexOf<T>(IReadOnlyList<AlgorithmChoice<T>> items, T value) where T : struct, Enum
    {
        for (int i = 0; i < items.Count; i++)
            if (EqualityComparer<T>.Default.Equals(items[i].Value, value)) return i;
        return 0;
    }

    // Valeur choisie, ou « fallback » si rien n'est sélectionné
    public static T Selected<T>(object? selectedItem, T fallback) where T : struct, Enum =>
        selectedItem is AlgorithmChoice<T> c ? c.Value : fallback;
}
