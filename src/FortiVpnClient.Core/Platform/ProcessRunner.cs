using System.Diagnostics;
using System.IO;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Platform;

// Lance un programme système sans shell : chaque argument est passé tel quel (aucune interprétation)
public static class ProcessRunner
{
    // Emplacements standards de « ip » (iproute2) : chemin absolu, jamais le PATH
    private static readonly string[] IpLocations = { "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip" };

    public static string FindIpCommand() =>
        IpLocations.FirstOrDefault(File.Exists)
        ?? throw new FileNotFoundException(Loc.T("Commande « ip » introuvable : installe le paquet iproute2.",
                                                 "Command \"ip\" not found: install the iproute2 package."));

    public static async Task<(int ExitCode, string Output)> RunAsync(string program, IEnumerable<string> arguments)
    {
        var psi = new ProcessStartInfo
        {
            FileName = program,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var a in arguments) psi.ArgumentList.Add(a);
        psi.Environment["LC_ALL"] = "C";   // messages d'erreur stables

        using var process = Process.Start(psi)!;
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        await Task.WhenAll(stdoutTask, stderrTask);
        await process.WaitForExitAsync();
        return (process.ExitCode, stdoutTask.Result + stderrTask.Result);
    }
}
