using System.Text;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Cli;

// Saisie au terminal. Les secrets ne s'affichent pas et ne passent jamais par un string
// (sauf entrée redirigée depuis un fichier ou un pipe, où la ligne est lue telle quelle).
internal static class Prompt
{
    // current : valeur actuelle, gardée si l'utilisateur appuie seulement sur Entrée
    public static string Ask(string label, string? current = null)
    {
        Console.Write(current is null ? Loc.T($"{label} : ", $"{label}: ") : Loc.T($"{label} [{current}] : ", $"{label} [{current}]: "));
        string line = (Console.ReadLine() ?? "").Trim();
        return line.Length == 0 && current is not null ? current : line;
    }

    // Choix dans une liste numérotée. Entrée = garder « current » (marqué d'une *)
    public static T Choose<T>(string label, IReadOnlyList<T> values, Func<T, string> name, T current)
    {
        Console.WriteLine(label);
        int currentIndex = -1;
        for (int i = 0; i < values.Count; i++)
        {
            bool isCurrent = EqualityComparer<T>.Default.Equals(values[i], current);
            if (isCurrent) currentIndex = i;
            Console.WriteLine($"  {i + 1,2}. {name(values[i])}{(isCurrent ? " *" : "")}");
        }
        string answer = Ask(Loc.T("Choix", "Choice"), currentIndex >= 0 ? (currentIndex + 1).ToString() : null);
        if (int.TryParse(answer, out int n) && n >= 1 && n <= values.Count)
            return values[n - 1];
        throw new CliException(Loc.T($"Choix invalide : un numéro de 1 à {values.Count}.", $"Invalid choice: a number from 1 to {values.Count}."));
    }

    public static bool Confirm(string question)
    {
        Console.Write($"{question} ({Loc.T("o/N", "y/N")}) ");
        string answer = (Console.ReadLine() ?? "").Trim().ToLowerInvariant();
        return answer is "o" or "oui" or "y" or "yes";
    }

    // Secret sans écho. Renvoie null si vide (= garder l'actuel, ou absent)
    public static byte[]? Secret(string label, Encoding encoding)
    {
        Console.Write(Loc.T($"{label} : ", $"{label}: "));
        char[] chars;
        int length = 0;

        if (Console.IsInputRedirected)
        {
            string line = Console.ReadLine() ?? "";
            chars = line.ToCharArray();
            length = chars.Length;
        }
        else
        {
            chars = new char[256];
            while (true)
            {
                var key = Console.ReadKey(intercept: true);
                if (key.Key == ConsoleKey.Enter) break;
                if (key.Key == ConsoleKey.Backspace)
                {
                    if (length > 0) chars[--length] = '\0';
                    continue;
                }
                if (key.KeyChar == '\0' || char.IsControl(key.KeyChar)) continue;
                if (length == chars.Length)
                {
                    var bigger = new char[chars.Length * 2];
                    chars.AsSpan(0, length).CopyTo(bigger);
                    Array.Clear(chars);
                    chars = bigger;
                }
                chars[length++] = key.KeyChar;
            }
            Console.WriteLine();
        }

        try
        {
            return length == 0 ? null : encoding.GetBytes(chars, 0, length);
        }
        finally
        {
            Array.Clear(chars);
        }
    }
}
