using Avalonia;

namespace FortiVpnClient.Desktop;

public static class Program
{
    // « --tray » : démarrage sans fenêtre (icône seulement). « --preview <thème> <fr|en> » : aperçu de développement.
    [STAThread]
    public static int Main(string[] args)
    {
        // Une seule fenêtre par session : un second lancement ramène simplement la première
        if (!args.Contains("--preview") && !args.Contains("--preview-about") && SingleInstance.SignalExisting())
            return 0;

        return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args, Avalonia.Controls.ShutdownMode.OnExplicitShutdown);
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();
}
