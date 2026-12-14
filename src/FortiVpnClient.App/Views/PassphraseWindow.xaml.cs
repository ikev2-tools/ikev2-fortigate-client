using System.Windows;
using FortiVpnClient.App.Localization;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.App.Views;

// Demande un mot de passe de protection pour un fichier .fvpn :
//  - mode « définir » (export) : deux champs (saisie + confirmation) ;
//  - mode « saisir » (import) : un seul champ.
// Le mot de passe est renvoyé en clair (nécessaire pour dériver la clé) ; la fenêtre ne le garde pas après fermeture.
public partial class PassphraseWindow : Window
{
    private readonly bool _confirm;

    // Mot de passe saisi, valide seulement si DialogResult == true. À ne pas conserver.
    public string Passphrase { get; private set; } = "";

    // confirmNew : true pour l'export (définir + confirmer), false pour l'import (saisir).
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
        ConfirmPanel.Visibility = confirmNew ? Visibility.Visible : Visibility.Collapsed;

        Loaded += (_, _) => PassBox.Focus();
    }

    private void Ok_Click(object sender, RoutedEventArgs e)
    {
        string pass = PassBox.Password;
        if (pass.Length == 0) { ShowError(Tr.T("PassphraseEmpty")); return; }
        if (_confirm)
        {
            if (pass.Length < ProfileExchange.MinPassphraseLength) { ShowError(Tr.T("PassphraseTooShort")); return; }
            if (ProfileExchange.PassphraseProblem(pass) is not null) { ShowError(Tr.T("PassphraseTooSimple")); return; }
            if (pass != ConfirmBox.Password) { ShowError(Tr.T("PassphraseMismatch")); return; }
        }
        Passphrase = pass;
        DialogResult = true;
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorPanel.Visibility = Visibility.Visible;
    }

    protected override void OnClosed(EventArgs e)
    {
        PassBox.Clear();
        ConfirmBox.Clear();
        Passphrase = "";
        base.OnClosed(e);
    }
}
