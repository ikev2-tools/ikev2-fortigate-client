using System.ComponentModel;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.App.ViewModels;

// Une connexion dans la liste : le profil et l'état de sa session (pastille verte / orange)
public sealed class ProfileEntry : INotifyPropertyChanged
{
    private string _state = "Disconnected";

    public ProfileEntry(VpnProfile profile) => Profile = profile;

    public VpnProfile Profile { get; }
    public Guid Id => Profile.Id;
    public string Name => Profile.Name;
    public string Identity => Profile.Identity;

    // Disconnected, Connecting, Connected, Disconnecting
    public string State
    {
        get => _state;
        set
        {
            if (_state == value) return;
            _state = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(State)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsActive)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsConnected)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsBusy)));
        }
    }

    public bool IsActive => _state != "Disconnected";
    public bool IsConnected => _state == "Connected";
    public bool IsBusy => _state is "Connecting" or "Disconnecting";

    private bool _needsSecrets;
    // true : PSK, mot de passe ou identifiant pas encore saisis (connexion importée à compléter)
    public bool NeedsSecrets
    {
        get => _needsSecrets;
        set
        {
            if (_needsSecrets == value) return;
            _needsSecrets = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(NeedsSecrets)));
        }
    }

    private bool _serverChanged;
    // true : connexion bloquée, ce n'est pas le FortiGate habituel (« Faire confiance au nouveau serveur » possible)
    public bool ServerChanged
    {
        get => _serverChanged;
        set
        {
            if (_serverChanged == value) return;
            _serverChanged = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(ServerChanged)));
        }
    }

    private int _securityAlerts;
    // Alertes d'attaque depuis le début de la connexion
    public int SecurityAlerts
    {
        get => _securityAlerts;
        set
        {
            if (_securityAlerts == value) return;
            _securityAlerts = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(SecurityAlerts)));
        }
    }

    public override string ToString() => Name;

    public event PropertyChangedEventHandler? PropertyChanged;
}
