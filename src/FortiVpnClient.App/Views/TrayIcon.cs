using System.ComponentModel;
using System.Drawing;
using System.Windows;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.ViewModels;
using Forms = System.Windows.Forms;

namespace FortiVpnClient.App.Views;

// Icône près de l'horloge (zone de notification), comme FortiClient :
//  - rose, cadenas fermé = connecté ; gris, cadenas ouvert = déconnecté ;
//  - double-clic : ouvre la fenêtre ;
//  - clic droit : Ouvrir, Se connecter (choix de la connexion), Se déconnecter, Quitter ;
//  - bulles de notification à la connexion, à une coupure ou à un échec.
public sealed class TrayIcon : IDisposable
{
    private readonly MainViewModel _vm;
    private readonly Action _showWindow;
    private readonly Func<Task> _quit;
    private readonly Forms.NotifyIcon _icon;
    private readonly Icon _on, _off;
    private readonly Forms.ToolStripMenuItem _connect, _disconnect, _header, _open, _quitItem;
    private Action? _tipClicked;   // action de la dernière bulle (ex. proposer la mise à jour), sinon simple ouverture

    public TrayIcon(MainViewModel vm, Action showWindow, Func<Task> quit)
    {
        _vm = vm;
        _showWindow = showWindow;
        _quit = quit;
        _on = LoadIcon("tray-on.ico");
        _off = LoadIcon("tray-off.ico");

        _header = new Forms.ToolStripMenuItem(AppInfo.DisplayName) { Enabled = false };
        _connect = new Forms.ToolStripMenuItem(Tr.T("Connect"));
        _disconnect = new Forms.ToolStripMenuItem(Tr.T("Disconnect"));
        _open = new Forms.ToolStripMenuItem(Tr.T("TrayOpen"), null, (_, _) => _showWindow()) { Font = new Font(Forms.Control.DefaultFont, System.Drawing.FontStyle.Bold) };
        _quitItem = new Forms.ToolStripMenuItem(Tr.T("TrayQuit"), null, async (_, _) => await _quit());

        var menu = new Forms.ContextMenuStrip();
        menu.Items.AddRange(new Forms.ToolStripItem[]
        {
            _header, new Forms.ToolStripSeparator(), _open, _connect, _disconnect, new Forms.ToolStripSeparator(), _quitItem
        });
        menu.Opening += (_, _) => RefreshMenu();

        _icon = new Forms.NotifyIcon { Icon = _off, ContextMenuStrip = menu, Visible = true };
        _icon.DoubleClick += (_, _) => _showWindow();
        _icon.BalloonTipClicked += (_, _) =>
        {
            var action = _tipClicked;
            _tipClicked = null;
            _showWindow();
            action?.Invoke();
        };

        _vm.PropertyChanged += OnVmChanged;
        Tr.I.PropertyChanged += (_, _) => Refresh();
        _vm.Notify += (title, text, isError) =>
        {
            _tipClicked = null;
            _icon.ShowBalloonTip(5000, title, text, isError ? Forms.ToolTipIcon.Warning : Forms.ToolTipIcon.Info);
        };
        Refresh();
    }

    // onClick : appelé (après ouverture de la fenêtre) si l'utilisateur clique sur la bulle
    public void ShowTip(string title, string text, Action? onClick = null)
    {
        _tipClicked = onClick;
        _icon.ShowBalloonTip(onClick is null ? 4000 : 8000, title, text, Forms.ToolTipIcon.Info);
    }

    private static Icon LoadIcon(string name)
    {
        var info = Application.GetResourceStream(new Uri($"pack://application:,,,/Assets/{name}"))
                   ?? throw new InvalidOperationException($"Icon {name} not found.");
        using var s = info.Stream;
        return new Icon(s, Forms.SystemInformation.SmallIconSize);
    }

    private void OnVmChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(MainViewModel.AnyConnected) or nameof(MainViewModel.AnyActive)
            or nameof(MainViewModel.ServiceAvailable) or nameof(MainViewModel.Status))
            Refresh();
    }

    // Icône rose dès qu'au moins une connexion est établie
    private void Refresh()
    {
        var connected = _vm.ConnectedSessions;
        _icon.Icon = _vm.AnyConnected ? _on : _off;
        string text = !_vm.ServiceAvailable ? Tr.T("TrayServiceDown")
            : connected.Count > 1 ? Tr.F("TrayConnectedMany", connected.Count)
            : connected.Count == 1 ? Tr.F("TrayConnected", _vm.NameOf(connected[0]))
            : _vm.AnyActive ? Tr.T("TrayConnecting")
            : Tr.T("TrayDisconnected");
        string tip = $"{AppInfo.DisplayName} : {text}";
        _icon.Text = tip.Length > 63 ? tip[..63] : tip;   // limite Windows
    }

    // « Se connecter » : les connexions inactives ; « Se déconnecter » : les actives (et « Tout déconnecter »)
    private void RefreshMenu()
    {
        _vm.ReloadProfiles();
        int connectedCount = _vm.ConnectedSessions.Count;
        _header.Text = connectedCount switch
        {
            0 => $"{AppInfo.DisplayName} — {Tr.T("Disconnected")}",
            1 => $"{AppInfo.DisplayName} — {Tr.T("Connected")}",
            _ => $"{AppInfo.DisplayName} — {Tr.F("TrayConnectedMany", connectedCount)}"
        };
        _open.Text = Tr.T("TrayOpen");
        _connect.Text = Tr.T("Connect");
        _disconnect.Text = Tr.T("Disconnect");
        _quitItem.Text = Tr.T("TrayQuit");

        _connect.DropDownItems.Clear();
        foreach (var p in _vm.Profiles)
        {
            var id = p.Id;
            _connect.DropDownItems.Add(new Forms.ToolStripMenuItem(p.Name, null, async (_, _) =>
            {
                _vm.SelectProfile(id);
                await _vm.ConnectAsync(id);
            }) { Checked = p.IsActive, Enabled = !p.IsActive });
        }

        var active = _vm.ActiveSessions;
        _disconnect.DropDownItems.Clear();
        foreach (var s in active)
        {
            var id = s.ProfileId;
            _disconnect.DropDownItems.Add(new Forms.ToolStripMenuItem(_vm.NameOf(s), null,
                async (_, _) => await _vm.DisconnectAsync(id)));
        }
        if (active.Count > 1)
        {
            _disconnect.DropDownItems.Add(new Forms.ToolStripSeparator());
            _disconnect.DropDownItems.Add(new Forms.ToolStripMenuItem(Tr.T("DisconnectAll"), null,
                async (_, _) => await _vm.DisconnectAllAsync()));
        }

        _connect.Enabled = _vm.ServiceAvailable && !_vm.IsTestRunning && _vm.Profiles.Any(p => !p.IsActive);
        _disconnect.Enabled = active.Count > 0;
    }

    public void Dispose()
    {
        _vm.PropertyChanged -= OnVmChanged;
        _icon.Visible = false;
        _icon.Dispose();
        _on.Dispose();
        _off.Dispose();
    }
}
