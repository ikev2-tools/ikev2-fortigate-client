using System.Buffers.Binary;
using FortiVpnClient.Core.Ipc;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Ipc;

public class IpcProtocolTests
{
    [Fact]
    public async Task Requete_aller_retour_avec_profil_et_secrets()
    {
        var ms = new MemoryStream();
        var sent = new IpcRequest
        {
            Command = IpcCommand.Connect,
            Profile = new VpnProfile { Name = "Test", Server = "vpn.example.com", Identity = "u", Subnets = { "10.0.0.0/24" } },
            Psk = new byte[] { 1, 2, 3 },
            PasswordUtf16 = new byte[] { 4, 0, 5, 0 }
        };
        await IpcProtocol.WriteAsync(ms, sent);
        ms.Position = 0;

        var got = await IpcProtocol.ReadAsync<IpcRequest>(ms);
        Assert.NotNull(got);
        Assert.Equal(IpcCommand.Connect, got!.Command);
        Assert.Equal("vpn.example.com", got.Profile!.Server);
        Assert.Equal(new byte[] { 1, 2, 3 }, got.Psk);
        Assert.Equal(new byte[] { 4, 0, 5, 0 }, got.PasswordUtf16);
    }

    [Fact]
    public async Task Evenement_d_etat_aller_retour()
    {
        var ms = new MemoryStream();
        Guid a = Guid.NewGuid(), b = Guid.NewGuid();
        await IpcProtocol.WriteAsync(ms, new IpcEvent
        {
            Kind = IpcEventKind.Status,
            Status = new IpcStatus
            {
                Sessions =
                {
                    new IpcSessionStatus { ProfileId = a, State = "Connected", BytesSent = 42, Device = "FortiVpnClient" },
                    new IpcSessionStatus { ProfileId = b, State = "Connecting" }
                }
            }
        });
        ms.Position = 0;
        var e = await IpcProtocol.ReadAsync<IpcEvent>(ms);
        Assert.Equal(2, e!.Status!.Sessions.Count);
        Assert.Equal(a, e.Status.Sessions[0].ProfileId);
        Assert.Equal("Connected", e.Status.Sessions[0].State);
        Assert.Equal(42, e.Status.Sessions[0].BytesSent);
        Assert.Equal("Connecting", e.Status.Sessions[1].State);
    }

    [Fact]
    public async Task Deconnexion_cible_une_connexion()
    {
        var ms = new MemoryStream();
        Guid id = Guid.NewGuid();
        await IpcProtocol.WriteAsync(ms, new IpcRequest { Command = IpcCommand.Disconnect, ProfileId = id });
        ms.Position = 0;
        var r = await IpcProtocol.ReadAsync<IpcRequest>(ms);
        Assert.Equal(IpcCommand.Disconnect, r!.Command);
        Assert.Equal(id, r.ProfileId);
    }

    [Fact]
    public async Task Flux_vide_renvoie_null() =>
        Assert.Null(await IpcProtocol.ReadAsync<IpcEvent>(new MemoryStream()));

    [Fact]
    public async Task Message_annonce_trop_grand_refuse()
    {
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, IpcProtocol.MaxMessageBytes + 1);
        await Assert.ThrowsAsync<InvalidDataException>(() => IpcProtocol.ReadAsync<IpcRequest>(new MemoryStream(header)));
    }

    [Fact]
    public async Task Message_tronque_refuse()
    {
        var bytes = new byte[4 + 3];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, 50);
        await Assert.ThrowsAsync<EndOfStreamException>(() => IpcProtocol.ReadAsync<IpcRequest>(new MemoryStream(bytes)));
    }

    [Fact]
    public void Wipe_efface_les_secrets()
    {
        var r = new IpcRequest { Psk = new byte[] { 9, 9 }, PasswordUtf16 = new byte[] { 8, 8 } };
        r.Wipe();
        Assert.All(r.Psk!, b => Assert.Equal(0, b));
        Assert.All(r.PasswordUtf16!, b => Assert.Equal(0, b));
    }
}
