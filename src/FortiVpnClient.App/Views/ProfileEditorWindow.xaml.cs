using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.ViewModels;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Security;

namespace FortiVpnClient.App.Views;

// Création ou modification d'un profil. Les secrets passent par SecurePassword (jamais par un string)
// et sont écrits directement dans le coffre Windows.
public partial class ProfileEditorWindow : Window
{
    private readonly VpnProfile? _existing;

    public VpnProfile? Result { get; private set; }
    public bool ImportedLegacySecrets { get; private set; }

    public ProfileEditorWindow(VpnProfile? existing)
    {
        InitializeComponent();
        _existing = existing;

        if (existing is not null)
        {
            Title = Tr.F("EditConnection", existing.Name);
            HeaderText.Text = Tr.F("EditConnection", existing.Name);
            NameBox.Text = existing.Name;
            ServerBox.Text = existing.Server;
            IdentityBox.Text = existing.Identity;
            SubnetsBox.Text = string.Join(Environment.NewLine, existing.Subnets);
            KeepSecretsHint.Visibility = Visibility.Visible;
            _transport = existing.Transport;
            TcpPortBox.Text = existing.TcpPort.ToString();
        }
        else
        {
            Title = Tr.T("NewConnection");
            HeaderText.Text = Tr.T("NewConnection");
            TcpPortBox.Text = VpnProfile.DefaultTcpPort.ToString();
        }
        UpdateTransport();
        LoadAlgorithms(existing ?? new VpnProfile());

        if (LegacySecretStore.Exists)
        {
            ImportLegacyBox.Visibility = Visibility.Visible;
            ImportLegacyHint.Visibility = Visibility.Visible;
        }

        // Jamais plus haute que l'écran : sur un portable, les cartes défilent et les boutons restent visibles
        MaxHeight = Math.Max(MinHeight, SystemParameters.WorkArea.Height - ScreenMargin);
        SourceInitialized += (_, _) => FitToScreen();
        Loaded += (_, _) => NameBox.Focus();
    }

    private const double ScreenMargin = 16;

    // Zone de travail de l'écran de la fenêtre parente (ou de celle-ci), convertie en unités WPF
    private void FitToScreen()
    {
        var anchor = Owner ?? (Window)this;
        IntPtr handle = new WindowInteropHelper(anchor).Handle;
        if (handle == IntPtr.Zero || PresentationSource.FromVisual(this)?.CompositionTarget is not { } target) return;
        double height = System.Windows.Forms.Screen.FromHandle(handle).WorkingArea.Height * target.TransformFromDevice.M22;
        if (height > 0) MaxHeight = Math.Max(MinHeight, height - ScreenMargin);
    }

    private VpnTransport _transport = VpnTransport.Udp;

    private void Transport_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string tag } && Enum.TryParse(tag, out VpnTransport t))
        {
            _transport = t;
            UpdateTransport();
        }
    }

    // Choix actif en surbrillance ; port TCP visible seulement s'il sert
    private void UpdateTransport()
    {
        foreach (var (button, value) in new[] { (UdpButton, VpnTransport.Udp), (TcpButton, VpnTransport.Tcp), (AutoButton, VpnTransport.Auto) })
        {
            bool on = value == _transport;
            button.Background = on ? (Brush)FindResource("Rose") : Brushes.Transparent;
            button.Foreground = (Brush)FindResource(on ? "OnAccent" : "InkSoft");
        }
        TcpPortPanel.Visibility = _transport == VpnTransport.Udp ? Visibility.Collapsed : Visibility.Visible;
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

    private void EspEncryption_Changed(object sender, SelectionChangedEventArgs e) => UpdateEspIntegrity();

    // AES-GCM authentifie lui-même le tunnel : l'intégrité de la Phase 2 ne sert pas
    private void UpdateEspIntegrity()
    {
        if (EspIntegrityBox is null) return;
        var enc = AlgorithmChoices.Selected(EspEncryptionBox.SelectedItem, EspSuite.Default.Encryption);
        EspIntegrityBox.IsEnabled = !CryptoAlgorithms.IsAead(enc);
    }

    private void ImportLegacy_Changed(object sender, RoutedEventArgs e)
    {
        bool import = ImportLegacyBox.IsChecked == true;
        PskBox.IsEnabled = !import;
        PasswordBox.IsEnabled = !import;
        if (import)
        {
            PskBox.Clear();
            PasswordBox.Clear();
        }
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        var profile = new VpnProfile
        {
            Id = _existing?.Id ?? Guid.NewGuid(),
            Name = NameBox.Text,
            Server = ServerBox.Text,
            Identity = IdentityBox.Text,
            Subnets = SubnetsBox.Text
                .Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToList(),
            Transport = _transport,
            // Port illisible : conservé à 0 pour que la validation le signale
            TcpPort = int.TryParse(TcpPortBox.Text.Trim(), out int port) ? port
                : _transport == VpnTransport.Udp ? (_existing?.TcpPort ?? VpnProfile.DefaultTcpPort) : 0,
            IkeEncryption = AlgorithmChoices.Selected(IkeEncryptionBox.SelectedItem, IkeSuite.Default.Encryption),
            IkeHash = AlgorithmChoices.Selected(IkeHashBox.SelectedItem, IkeSuite.Default.Hash),
            DhGroup = AlgorithmChoices.Selected(DhGroupBox.SelectedItem, VpnProfile.DefaultDhGroup),
            EspEncryption = AlgorithmChoices.Selected(EspEncryptionBox.SelectedItem, EspSuite.Default.Encryption),
            EspIntegrity = AlgorithmChoices.Selected(EspIntegrityBox.SelectedItem, EspSuite.Default.Integrity)
        };

        bool import = ImportLegacyBox.IsChecked == true;
        byte[]? psk = null, password = null;
        try
        {
            if (import)
            {
                psk = LegacySecretStore.LoadPsk();
                password = LegacySecretStore.LoadPassword();
            }
            else
            {
                if (PskBox.SecurePassword.Length > 0) psk = SecretBytes.Utf8(PskBox.SecurePassword);
                if (PasswordBox.SecurePassword.Length > 0) password = SecretBytes.Utf16(PasswordBox.SecurePassword);
            }

            ProfileStore.Save(profile, psk, password);

            if (import)
            {
                LegacySecretStore.Delete();
                ImportedLegacySecrets = true;
            }

            Result = profile;
            DialogResult = true;
        }
        catch (ProfileValidationException ex)
        {
            ShowError(string.Join(Environment.NewLine, ex.Errors));
        }
        catch (Exception ex)
        {
            ShowError(Tr.F("SaveFailed", ex.Message));
        }
        finally
        {
            if (psk is not null) Array.Clear(psk);
            if (password is not null) Array.Clear(password);
        }
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorPanel.Visibility = Visibility.Visible;
    }

    protected override void OnClosed(EventArgs e)
    {
        PskBox.Clear();
        PasswordBox.Clear();
        base.OnClosed(e);
    }
}
