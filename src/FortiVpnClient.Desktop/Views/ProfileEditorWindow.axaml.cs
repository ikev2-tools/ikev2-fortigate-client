using System.Text;
using Avalonia.Controls;
using Avalonia.Interactivity;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.ViewModels;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Desktop.ViewModels;

namespace FortiVpnClient.Desktop.Views;

// Création ou modification d'une connexion. Résultat : le profil enregistré, ou null (annulé).
// Les secrets saisis sont convertis en octets, envoyés au coffre (Linux : par le service), puis les champs
// sont vidés. Vides en modification : les secrets déjà enregistrés sont gardés.
public partial class ProfileEditorWindow : Window
{
    private readonly VpnProfile? _existing;
    private readonly DesktopViewModel? _vm;
    private VpnTransport _transport = VpnTransport.Udp;

    public ProfileEditorWindow() : this(null, null) { }

    public ProfileEditorWindow(VpnProfile? existing, DesktopViewModel? vm)
    {
        InitializeComponent();
        _existing = existing;
        _vm = vm;

        if (existing is not null)
        {
            Title = HeaderText.Text = Tr.F("EditConnection", existing.Name);
            NameBox.Text = existing.Name;
            ServerBox.Text = existing.Server;
            IdentityBox.Text = existing.Identity;
            SubnetsBox.Text = string.Join(Environment.NewLine, existing.Subnets);
            KeepSecretsHint.IsVisible = true;
            _transport = existing.Transport;
            TcpPortBox.Text = existing.TcpPort.ToString();
        }
        else
        {
            Title = HeaderText.Text = Tr.T("NewConnection");
            TcpPortBox.Text = VpnProfile.DefaultTcpPort.ToString();
        }
        VaultHint.Text = Tr.T(DesktopViewModel.ServerSideProfiles ? "VaultHintLinux" : "VaultHint");
        UpdateTransport();
        LoadAlgorithms(existing ?? new VpnProfile());

        // Jamais plus haute que l'écran : sur un portable, les cartes défilent et les boutons restent visibles.
        // Estimation tout de suite (écran principal), puis correction d'après l'écran réel une fois ouverte.
        FitToScreen();
        Opened += (_, _) =>
        {
            FitToScreen();
            NameBox.Focus();
        };
    }

    private const double ScreenMargin = 16;

    private void FitToScreen()
    {
        var screen = Screens.ScreenFromWindow(this) ?? Screens.Primary;
        if (screen is null || screen.Scaling <= 0) return;
        double height = screen.WorkingArea.Height / screen.Scaling;
        if (height > 0) MaxHeight = Math.Max(MinHeight, height - ScreenMargin);
    }

    private void Transport_Click(object? sender, RoutedEventArgs e)
    {
        if (sender is Control { Tag: string tag } && Enum.TryParse(tag, out VpnTransport t))
        {
            _transport = t;
            UpdateTransport();
        }
    }

    private void UpdateTransport()
    {
        UdpButton.Classes.Set("on", _transport == VpnTransport.Udp);
        TcpButton.Classes.Set("on", _transport == VpnTransport.Tcp);
        AutoButton.Classes.Set("on", _transport == VpnTransport.Auto);
        TcpPortPanel.IsVisible = _transport != VpnTransport.Udp;
        TransportHint.Text = Tr.T(_transport switch
        {
            VpnTransport.Tcp => "TransportTcpHint",
            VpnTransport.Auto => "TransportAutoHint",
            _ => "TransportUdpHint"
        });
    }

    // Listes des algorithmes ; nouvelle connexion : valeurs par défaut de VpnProfile
    private readonly List<AlgorithmChoice<EncryptionAlgorithm>> _ikeEncryptions = AlgorithmChoices.Encryptions();
    private readonly List<AlgorithmChoice<IntegrityAlgorithm>> _ikeHashes = AlgorithmChoices.Hashes();
    private readonly List<AlgorithmChoice<DhGroup>> _groups = AlgorithmChoices.Groups();
    private readonly List<AlgorithmChoice<EncryptionAlgorithm>> _espEncryptions = AlgorithmChoices.Encryptions();
    private readonly List<AlgorithmChoice<IntegrityAlgorithm>> _espIntegrities = AlgorithmChoices.Hashes();

    private void LoadAlgorithms(VpnProfile p)
    {
        IkeEncryptionBox.ItemsSource = _ikeEncryptions;
        IkeHashBox.ItemsSource = _ikeHashes;
        DhGroupBox.ItemsSource = _groups;
        EspEncryptionBox.ItemsSource = _espEncryptions;
        EspIntegrityBox.ItemsSource = _espIntegrities;

        IkeEncryptionBox.SelectedIndex = AlgorithmChoices.IndexOf(_ikeEncryptions, p.IkeEncryption);
        IkeHashBox.SelectedIndex = AlgorithmChoices.IndexOf(_ikeHashes, p.IkeHash);
        DhGroupBox.SelectedIndex = AlgorithmChoices.IndexOf(_groups, p.DhGroup);
        EspEncryptionBox.SelectedIndex = AlgorithmChoices.IndexOf(_espEncryptions, p.EspEncryption);
        EspIntegrityBox.SelectedIndex = AlgorithmChoices.IndexOf(_espIntegrities, p.EspIntegrity);
        UpdateEspIntegrity();
    }

    private void EspEncryption_Changed(object? sender, SelectionChangedEventArgs e) => UpdateEspIntegrity();

    // AES-GCM authentifie lui-même le tunnel : l'intégrité de la Phase 2 ne sert pas
    private void UpdateEspIntegrity()
    {
        if (EspIntegrityBox is null) return;
        var enc = AlgorithmChoices.Selected(EspEncryptionBox.SelectedItem, EspSuite.Default.Encryption);
        EspIntegrityBox.IsEnabled = !CryptoAlgorithms.IsAead(enc);
    }

    private void Cancel_Click(object? sender, RoutedEventArgs e) => Close(null);

    private async void Save_Click(object? sender, RoutedEventArgs e)
    {
        if (_vm is null) { Close(null); return; }

        var profile = new VpnProfile
        {
            Id = _existing?.Id ?? Guid.NewGuid(),
            Name = NameBox.Text ?? "",
            Server = ServerBox.Text ?? "",
            Identity = IdentityBox.Text ?? "",
            Subnets = (SubnetsBox.Text ?? "")
                .Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToList(),
            Transport = _transport,
            TcpPort = int.TryParse((TcpPortBox.Text ?? "").Trim(), out int port) ? port
                : _transport == VpnTransport.Udp ? (_existing?.TcpPort ?? VpnProfile.DefaultTcpPort) : 0,
            IkeEncryption = AlgorithmChoices.Selected(IkeEncryptionBox.SelectedItem, IkeSuite.Default.Encryption),
            IkeHash = AlgorithmChoices.Selected(IkeHashBox.SelectedItem, IkeSuite.Default.Hash),
            DhGroup = AlgorithmChoices.Selected(DhGroupBox.SelectedItem, VpnProfile.DefaultDhGroup),
            EspEncryption = AlgorithmChoices.Selected(EspEncryptionBox.SelectedItem, EspSuite.Default.Encryption),
            EspIntegrity = AlgorithmChoices.Selected(EspIntegrityBox.SelectedItem, EspSuite.Default.Integrity)
        };

        // PSK en UTF-8, mot de passe en UTF-16LE (MSCHAPv2), comme sous Windows
        byte[]? psk = string.IsNullOrEmpty(PskBox.Text) ? null : Encoding.UTF8.GetBytes(PskBox.Text);
        byte[]? password = string.IsNullOrEmpty(PasswordBox.Text) ? null : Encoding.Unicode.GetBytes(PasswordBox.Text);
        if (_existing is null && (psk is null || password is null))
        {
            if (psk is not null) Array.Clear(psk);
            if (password is not null) Array.Clear(password);
            var missing = new List<string>();
            if (string.IsNullOrEmpty(PskBox.Text)) missing.Add(FortiVpnClient.Core.Localization.Loc.T("La PSK est obligatoire.", "The PSK is required."));
            if (string.IsNullOrEmpty(PasswordBox.Text)) missing.Add(FortiVpnClient.Core.Localization.Loc.T("Le mot de passe est obligatoire.", "The password is required."));
            ShowErrors(profile.Validate().Concat(missing));
            return;
        }

        SaveButton.IsEnabled = false;
        var errors = await _vm.SaveProfileAsync(profile, psk, password);   // efface psk et password
        SaveButton.IsEnabled = true;
        if (errors is not null)
        {
            ShowErrors(errors);
            return;
        }
        ClearSecrets();
        Close(profile);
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
