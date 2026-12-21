using System.Text;
using Avalonia.Controls;
using Avalonia.Interactivity;
using FortiVpnClient.App.Localization;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Desktop.ViewModels;

namespace FortiVpnClient.Desktop.Views;

// Demandée au moment de se connecter si des informations manquent (connexion importée, par exemple).
// Ne montre que les champs manquants. Les enregistre (via le service sous Linux), puis la connexion s'enchaîne.
// oneTime (Linux, connexion partagée que ce compte ne peut pas modifier) : rien n'est enregistré, les valeurs
// saisies sont rendues dans OneTime et envoyées avec la connexion, pour cette fois seulement.
public partial class CompleteConnectionWindow : Window
{
    private readonly DesktopViewModel _vm;
    private readonly VpnProfile _profile;
    private readonly MissingSecrets _missing;
    private readonly bool _oneTime;

    // Mode oneTime : ce qui a été saisi (à passer à DesktopViewModel.ConnectAsync, qui l'efface)
    public OneTimeSecrets? OneTime { get; private set; }

    public CompleteConnectionWindow() : this(null!, new VpnProfile(), new MissingSecrets(true, true, true)) { }

    public CompleteConnectionWindow(DesktopViewModel vm, VpnProfile profile, MissingSecrets missing, bool oneTime = false)
    {
        _vm = vm;
        _profile = profile;
        _missing = missing;
        _oneTime = oneTime;
        InitializeComponent();

        HeaderText.Text = Tr.F("CompleteTitle", profile.Name);
        Intro.Text = Tr.F(oneTime ? "CompleteIntroOnce" : "CompleteIntro", profile.Name);
        HintText.Text = oneTime ? Tr.F("CompleteOnceHint", profile.Name) : Tr.T("CompleteSecretsHint");
        SaveButton.Content = Tr.T(oneTime ? "ConnectOnce" : "SaveAndConnect");
        IdentityPanel.IsVisible = missing.Identity;
        PskPanel.IsVisible = missing.Psk;
        PasswordPanel.IsVisible = missing.Password;

        Opened += (_, _) =>
        {
            if (missing.Identity) IdentityBox.Focus();
            else if (missing.Psk) PskBox.Focus();
            else PasswordBox.Focus();
        };
    }

    private void Cancel_Click(object? sender, RoutedEventArgs e) => Close(false);

    private async void Save_Click(object? sender, RoutedEventArgs e)
    {
        var errors = new List<string>();
        string? identity = null;
        if (_missing.Identity)
        {
            identity = (IdentityBox.Text ?? "").Trim();
            if (identity.Length == 0) errors.Add(FortiVpnClient.Core.Localization.Loc.T("L'identifiant est obligatoire.", "The username is required."));
            else if (identity.Any(c => c > 127 || char.IsControl(c)))
                errors.Add(FortiVpnClient.Core.Localization.Loc.T("L'identifiant ne doit contenir que des caractères ASCII simples.", "The username must only contain plain ASCII characters."));
        }
        if (_missing.Psk && string.IsNullOrEmpty(PskBox.Text)) errors.Add(FortiVpnClient.Core.Localization.Loc.T("La PSK est obligatoire.", "The PSK is required."));
        if (_missing.Password && string.IsNullOrEmpty(PasswordBox.Text)) errors.Add(FortiVpnClient.Core.Localization.Loc.T("Le mot de passe est obligatoire.", "The password is required."));
        if (errors.Count > 0) { ShowErrors(errors); return; }

        // PSK en UTF-8, mot de passe en UTF-16LE (MSCHAPv2), comme ailleurs
        byte[]? psk = _missing.Psk ? Encoding.UTF8.GetBytes(PskBox.Text!) : null;
        byte[]? password = _missing.Password ? Encoding.Unicode.GetBytes(PasswordBox.Text!) : null;

        if (_oneTime)
        {
            // Rien n'est enregistré : les valeurs partent avec la demande de connexion, puis sont effacées
            OneTime = new OneTimeSecrets(identity, psk, password);
            ClearSecrets();
            Close(true);
            return;
        }

        SaveButton.IsEnabled = false;
        var result = await _vm.CompleteSecretsAsync(_profile, identity, psk, password);   // efface psk et password
        SaveButton.IsEnabled = true;
        if (result is not null) { ShowErrors(result); return; }

        ClearSecrets();
        Close(true);
    }

    private void ShowErrors(IEnumerable<string> errors)
    {
        ErrorText.Text = string.Join(Environment.NewLine, errors);
        ErrorPanel.IsVisible = true;
    }

    private void ClearSecrets()
    {
        PskBox.Text = "";
        PasswordBox.Text = "";
    }

    protected override void OnClosed(EventArgs e)
    {
        ClearSecrets();
        base.OnClosed(e);
    }
}
