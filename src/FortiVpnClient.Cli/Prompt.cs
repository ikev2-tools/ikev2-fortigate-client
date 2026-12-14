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
