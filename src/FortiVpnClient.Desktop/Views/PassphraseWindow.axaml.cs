using Avalonia.Controls;
using Avalonia.Interactivity;
using FortiVpnClient.App.Localization;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Desktop.Views;

// Demande un mot de passe de protection pour un fichier .fvpn :
//  - mode « définir » (export) : deux champs (saisie + confirmation) ;
//  - mode « saisir » (import) : un seul champ.
// Résultat : ShowDialog<bool> renvoie true si validé ; lire ensuite Passphrase.
public partial class PassphraseWindow : Window
{
    private readonly bool _confirm;

    public string Passphrase { get; private set; } = "";

    public PassphraseWindow() : this(false) { }

    public PassphraseWindow(bool confirmNew)
    {
        _confirm = confirmNew;
        InitializeComponent();

        HeaderText.Text = Tr.T(confirmNew ? "PassphraseSetTitle" : "PassphraseEnterTitle");
        Intro.Text = Tr.T(confirmNew ? "PassphraseSetIntro" : "PassphraseEnterIntro");
        PassLabel.Text = Tr.T("PassphraseLabel");
        ConfirmLabel.Text = Tr.T("PassphraseConfirmLabel");
        OkButton.Content = Tr.T(confirmNew ? "Export" : "Import");
        Hint.Text = Tr.T(confirmNew ? "PassphraseExportHint" : "PassphraseImportHint");
        ConfirmPanel.IsVisible = confirmNew;

        Opened += (_, _) => PassBox.Focus();
    }

    private void Cancel_Click(object? sender, RoutedEventArgs e) => Close(false);

    private void Ok_Click(object? sender, RoutedEventArgs e)
    {
        string pass = PassBox.Text ?? "";
        if (pass.Length == 0) { ShowError(Tr.T("PassphraseEmpty")); return; }
        if (_confirm)
        {
            if (pass.Length < ProfileExchange.MinPassphraseLength) { ShowError(Tr.T("PassphraseTooShort")); return; }
            if (ProfileExchange.PassphraseProblem(pass) is not null) { ShowError(Tr.T("PassphraseTooSimple")); return; }
            if (pass != (ConfirmBox.Text ?? "")) { ShowError(Tr.T("PassphraseMismatch")); return; }
        }
        Passphrase = pass;
        Close(true);
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorPanel.IsVisible = true;
    }

    protected override void OnClosed(EventArgs e)
    {
        PassBox.Text = "";
        ConfirmBox.Text = "";
        base.OnClosed(e);
    }
}
