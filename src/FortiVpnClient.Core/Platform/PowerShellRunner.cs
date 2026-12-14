using System.Diagnostics;
using System.Text;

namespace FortiVpnClient.Core.Platform;

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public static class PowerShellRunner
{
    // Chemin absolu : jamais de « powershell.exe » pris dans le dossier de l'application ou le dossier courant
    private static readonly string PowerShellPath = System.IO.Path.Combine(
        Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");

    public static async Task<(int ExitCode, string Output)> RunAsync(string script)
    {
        // Désactive la barre de progression, qui pollue la sortie avec du CLIXML
        string fullScript = "$ProgressPreference = 'SilentlyContinue'\n" + script;
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(fullScript));

        var psi = new ProcessStartInfo
        {
            FileName = PowerShellPath,
            Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -EncodedCommand {encoded}",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        using var process = Process.Start(psi)!;

        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        await Task.WhenAll(stdoutTask, stderrTask);
        await process.WaitForExitAsync();

        return (process.ExitCode, stdoutTask.Result + stderrTask.Result);
    }
}