using System.Text.RegularExpressions;

namespace FortiVpnClient.Core.Diagnostics;

public enum LogKind { Info, Success, Warning, Error, Detail, Security }

// Une ligne du journal, découpée pour l'affichage : heure, connexion concernée, type et message.
// Format reçu : « HH:mm:ss  [Connexion] ✔ message » (connexion et symbole facultatifs).
// Une ligne de détail commence par des espaces après l'heure (ex. le trafic sous une ligne d'état).
// ToString() rend la ligne d'origine : copier une entrée donne exactement le texte du journal.
public sealed partial class LogEntry
{
    public string Raw { get; }
    public string Time { get; }
    public string? Profile { get; }
    public LogKind Kind { get; }
    public string Message { get; }

    public bool HasTime => Time.Length > 0;
    public bool HasProfile => !string.IsNullOrEmpty(Profile);
    public bool IsInfo => Kind == LogKind.Info;
    public bool IsSuccess => Kind == LogKind.Success;
    public bool IsWarning => Kind == LogKind.Warning;
    public bool IsError => Kind == LogKind.Error;
    public bool IsDetail => Kind == LogKind.Detail;
    public bool IsSecurity => Kind == LogKind.Security;   // alerte de sécurité (🛡) : affichée comme une erreur, avec un bouclier

    private LogEntry(string raw, string time, string? profile, LogKind kind, string message)
    {
        Raw = raw; Time = time; Profile = profile; Kind = kind; Message = message;
    }

    public override string ToString() => Raw;

    [GeneratedRegex(@"^(\d{2}:\d{2}:\d{2}) {2}(.*)$", RegexOptions.Singleline)]
    private static partial Regex TimeRx();

    [GeneratedRegex(@"^\[([^\]\r\n]{1,80})\] (.*)$", RegexOptions.Singleline)]
    private static partial Regex ProfileRx();

    public static LogEntry Parse(string line)
    {
        line ??= "";
        string time = "", rest = line;
        var t = TimeRx().Match(line);
        if (t.Success) { time = t.Groups[1].Value; rest = t.Groups[2].Value; }

        // Ligne de détail : indentée sous la précédente
        if (rest.Length > 0 && char.IsWhiteSpace(rest[0]))
            return new LogEntry(line, time, null, LogKind.Detail, rest.Trim());

        string? profile = null;
        var p = ProfileRx().Match(rest);
        if (p.Success) { profile = p.Groups[1].Value; rest = p.Groups[2].Value; }

        var kind = LogKind.Info;
        foreach (var (symbol, k) in Markers)
        {
            if (rest.StartsWith(symbol, StringComparison.Ordinal))
            {
                kind = k;
                rest = rest[symbol.Length..].TrimStart();
                break;
            }
        }
        return new LogEntry(line, time, profile, kind, rest);
    }

    private static readonly (string Symbol, LogKind Kind)[] Markers =
    {
        ("🛡️", LogKind.Security), ("🛡", LogKind.Security),
        ("✔", LogKind.Success), ("✓", LogKind.Success), ("🔒", LogKind.Success),
        ("✖", LogKind.Error), ("✗", LogKind.Error), ("❌", LogKind.Error),
        ("⚠️", LogKind.Warning), ("⚠", LogKind.Warning),
    };
}
