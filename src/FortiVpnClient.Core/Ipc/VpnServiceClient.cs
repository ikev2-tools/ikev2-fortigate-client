using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace FortiVpnClient.Core.Ipc;

// Côté application : connexion au service, réception de l'état, du journal et des connexions,
// envoi des commandes. Reconnexion automatique si le service redémarre.
// Sécurité : le connecteur vérifie que l'autre bout est bien le service (compte Système / root) avant
// que quoi que ce soit ne soit envoyé.
public sealed class VpnServiceClient : IDisposable
{
    private readonly IIpcConnector _connector;
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private Stream? _stream;

    public VpnServiceClient() : this(IpcTransports.DefaultConnector()) { }

    public VpnServiceClient(IIpcConnector connector) => _connector = connector;

    public bool IsServiceAvailable { get; private set; }
    public string? LastConnectionError { get; private set; }

    public event Action<IpcStatus>? StatusReceived;
    public event Action<string>? LogReceived;
    public event Action<bool>? ServiceAvailabilityChanged;
    public event Action<IpcEvent>? ProfilesReceived;   // Linux : connexions du coffre du service
    public event Action<IpcEvent>? ResultReceived;     // Linux : réponse à SaveProfile / DeleteProfile
    public event Action<IpcUpdateStatus>? UpdateReceived;   // Windows installé : étapes de la mise à jour par le service

    public void Start() => _ = Task.Run(() => RunAsync(_cts.Token));

    private async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            Stream? stream = null;
            try
            {
                stream = await _connector.ConnectAsync(ct);
                _stream = stream;
                LastConnectionError = null;
                SetAvailable(true);

                while (!ct.IsCancellationRequested)
                {
                    IpcEvent? e;
                    try { e = await IpcProtocol.ReadAsync<IpcEvent>(stream, ct); }
                    catch (System.Text.Json.JsonException) { continue; }   // message entier lu mais inconnu (service plus récent) : ignoré
                    if (e is null) break;
                    switch (e.Kind)
                    {
                        case IpcEventKind.Status when e.Status is not null: StatusReceived?.Invoke(e.Status); break;
                        case IpcEventKind.Log when e.Log is not null: LogReceived?.Invoke(e.Log); break;
                        case IpcEventKind.Profiles: ProfilesReceived?.Invoke(e); break;
                        case IpcEventKind.Result: ResultReceived?.Invoke(e); break;
                        case IpcEventKind.Update when e.Update is not null: UpdateReceived?.Invoke(e.Update); break;
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) { LastConnectionError = ex.Message; }
            finally
            {
                _stream = null;
                stream?.Dispose();
                SetAvailable(false);
            }

            try { await Task.Delay(2000, ct); } catch (OperationCanceledException) { break; }
        }
    }

    private void SetAvailable(bool value)
    {
        if (IsServiceAvailable == value) return;
        IsServiceAvailable = value;
        ServiceAvailabilityChanged?.Invoke(value);
    }

    // Envoie une commande. Les secrets de la requête sont effacés dans tous les cas.
    public async Task<bool> SendAsync(IpcRequest request)
    {
        request.Language ??= FortiVpnClient.Core.Localization.Loc.Code;   // langue des messages renvoyés
        try
        {
            var stream = _stream;
            if (stream is null)
                return false;
            await _writeLock.WaitAsync();
            try
            {
                await IpcProtocol.WriteAsync(stream, request, _cts.Token);
                return true;
            }
            finally
            {
                _writeLock.Release();
            }
        }
        catch (Exception)
        {
            return false;
        }
        finally
        {
            request.Wipe();
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        _stream?.Dispose();
    }
}
