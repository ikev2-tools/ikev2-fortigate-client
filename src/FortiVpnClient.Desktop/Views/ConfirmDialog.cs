using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using FortiVpnClient.App.Localization;

namespace FortiVpnClient.Desktop.Views;

// Petite fenêtre Oui / Non aux couleurs du thème (Avalonia n'a pas de boîte de message intégrée)
public static class ConfirmDialog
{
    public static Task<bool> AskAsync(Window owner, string title, string message)
    {
        var yes = new Button { Content = Tr.T("Yes"), Classes = { "primary" }, Padding = new Thickness(22, 8), IsDefault = false };
        var no = new Button { Content = Tr.T("No"), Classes = { "secondary" }, Padding = new Thickness(18, 8), IsCancel = true, IsDefault = true };

        var dialog = new Window
        {
            Title = title,
            Width = 440,
            SizeToContent = SizeToContent.Height,
            CanResize = false,
            ShowInTaskbar = false,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Icon = owner.Icon,
            Content = new StackPanel
            {
                Margin = new Thickness(24, 22),
                Spacing = 18,
                Children =
                {
                    new TextBlock { Text = title, FontSize = 18, FontWeight = FontWeight.SemiBold },
                    new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap },
                    new StackPanel
                    {
                        Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 10,
                        Children = { no, yes }
                    }
                }
            }
        };
        dialog.Bind(Window.BackgroundProperty, dialog.GetResourceObservable("Blush"));
        dialog.Bind(Window.ForegroundProperty, dialog.GetResourceObservable("Ink"));
        yes.Click += (_, _) => dialog.Close(true);
        no.Click += (_, _) => dialog.Close(false);
        return dialog.ShowDialog<bool>(owner);
    }
}
