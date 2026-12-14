using System.Windows;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.ViewModels;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Security;

namespace FortiVpnClient.App.Views;

// Demandée au moment de se connecter si des informations manquent (connexion importée, par exemple).
// Ne montre que les champs manquants. Enregistre les secrets dans le coffre, puis la connexion s'enchaîne.
public partial class CompleteConnectionWindow : Window
{
    private readonly MainViewModel _vm;
    private readonly VpnProfile _profile;
    private readonly MissingSecrets _missing;

    public bool Completed { get; private set; }

    public CompleteConnectionWindow(MainViewModel vm, VpnProfile profile, MissingSecrets missing)
    {
        _vm = vm;
        _profile = profile;
        _missing = missing;
        InitializeComponent();

        HeaderText.Text = Tr.F("CompleteTitle", profile.Name);
        Intro.Text = Tr.F("CompleteIntro", profile.Name);
        IdentityPanel.Visibility = missing.Identity ? Visibility.Visible : Visibility.Collapsed;
        PskPanel.Visibility = missing.Psk ? Visibility.Visible : Visibility.Collapsed;
        PasswordPanel.Visibility = missing.Password ? Visibility.Visible : Visibility.Collapsed;

        Loaded += (_, _) =>
        {
            if (missing.Identity) IdentityBox.Focus();
            else if (missing.Psk) PskBox.Focus();
            else PasswordBox.Focus();
        };
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        var errors = new List<string>();
        string? identity = null;
        if (_missing.Identity)
        {
            identity = IdentityBox.Text.Trim();
            if (identity.Length == 0) errors.Add(Core.Localization.Loc.T("L'identifiant est obligatoire.", "The username is required."));
        }
        if (_missing.Psk && PskBox.SecurePassword.Length == 0) errors.Add(Core.Localization.Loc.T("La PSK est obligatoire.", "The PSK is required."));
        if (_missing.Password && PasswordBox.SecurePassword.Length == 0) errors.Add(Core.Localization.Loc.T("Le mot de passe est obligatoire.", "The password is required."));
        if (errors.Count > 0) { ShowErrors(errors); return; }

        byte[]? psk = _missing.Psk ? SecretBytes.Utf8(PskBox.SecurePassword) : null;
        byte[]? password = _missing.Password ? SecretBytes.Utf16(PasswordBox.SecurePassword) : null;

        var result = _vm.CompleteSecrets(_profile, identity, psk, password);   // efface psk et password
        if (result is not null) { ShowErrors(result); return; }

        Completed = true;
        DialogResult = true;
    }

    private void ShowErrors(IEnumerable<string> errors)
    {
        ErrorText.Text = string.Join(Environment.NewLine, errors);
        ErrorPanel.Visibility = Visibility.Visible;
    }

    protected override void OnClosed(EventArgs e)
    {
        PskBox.Clear();
        PasswordBox.Clear();
        base.OnClosed(e);
    }
}
