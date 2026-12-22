using FortiVpnClient.Core.Security;

namespace FortiVpnClient.Tests.Security;

public class ServerPinTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "fvpn-pins-" + Guid.NewGuid().ToString("N"));
    private ServerPinStore Store() => new(Path.Combine(_dir, "pins.json"));
    private static ServerPin Pin(string address = "203.0.113.1", string identity = "IPv4 203.0.113.1", string server = "vpn.example.com") =>
        new(server, address, identity, DateTime.UtcNow);

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    [Fact]
    public void First_Connection_Has_No_Pin()
    {
        Assert.Equal(PinCheck.NoPin, Store().Check(Guid.NewGuid(), Pin()).Result);
    }

    [Fact]
    public void Same_Server_Matches_After_Save()
    {
        var id = Guid.NewGuid();
        Store().Save(id, Pin());
        Assert.Equal(PinCheck.Match, Store().Check(id, Pin()).Result);   // relu depuis le fichier
    }

    [Theory]
    [InlineData("198.51.100.9", "IPv4 203.0.113.1")]   // autre adresse (DNS piégé, faux Wi-Fi)
    [InlineData("203.0.113.1", "FQDN rogue.example")]  // autre identité annoncée
    public void Different_Address_Or_Identity_Is_Changed(string address, string identity)
    {
        var id = Guid.NewGuid();
        var store = Store();
        store.Save(id, Pin());
        var (result, known) = store.Check(id, Pin(address, identity));
        Assert.Equal(PinCheck.Changed, result);
        Assert.Equal("203.0.113.1", known!.Address);
    }

    [Fact]
    public void Editing_The_Server_In_The_Profile_Starts_Over()
    {
        var id = Guid.NewGuid();
        var store = Store();
        store.Save(id, Pin());
        Assert.Equal(PinCheck.NoPin, store.Check(id, Pin("198.51.100.9", "x", server: "vpn2.example.com")).Result);
    }

    [Fact]
    public void Forget_Removes_The_Pin()
    {
        var id = Guid.NewGuid();
        var store = Store();
        store.Save(id, Pin());
        Assert.True(store.Forget(id));
        Assert.Equal(PinCheck.NoPin, store.Check(id, Pin("198.51.100.9")).Result);
        Assert.False(store.Forget(id));
    }

    [Theory]
    [InlineData("{not json")]
    [InlineData("{\"0f8fad5b-d9cb-469f-a165-70867728950e\": null}")]
    [InlineData("{\"0f8fad5b-d9cb-469f-a165-70867728950e\": {\"Server\": \"vpn\"}}")]
    public void Corrupted_File_Fails_Closed(string content)
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(Path.Combine(_dir, "pins.json"), content);
        // Pas de « NoPin » silencieux : la vérification ne doit pas être sautée
        Assert.Throws<ServerPinStoreUnreadableException>(() => Store().Check(Guid.NewGuid(), Pin()));
        Assert.Throws<ServerPinStoreUnreadableException>(() => Store().Save(Guid.NewGuid(), Pin()));
    }

    [Fact]
    public void Forget_On_A_Corrupted_File_Resets_The_Store()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(Path.Combine(_dir, "pins.json"), "{not json");
        var id = Guid.NewGuid();
        Assert.True(Store().Forget(id));                                    // « Faire confiance » répare
        Assert.Equal(PinCheck.NoPin, Store().Check(id, Pin()).Result);
        Store().Save(id, Pin());
        Assert.Equal(PinCheck.Match, Store().Check(id, Pin()).Result);
    }

    [Fact]
    public void Forget_On_A_Corrupted_File_Keeps_A_Backup()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(Path.Combine(_dir, "pins.json"), "{not json");
        Assert.True(Store().Forget(Guid.NewGuid()));
        Assert.Equal("{not json", File.ReadAllText(Path.Combine(_dir, "pins.json.bak")));
    }

    [Fact]
    public void Forget_Removes_Only_That_Pin_And_Keeps_A_Backup()
    {
        Guid mine = Guid.NewGuid(), other = Guid.NewGuid();
        var store = Store();
        store.Save(mine, Pin());
        store.Save(other, Pin("198.51.100.1", "IPv4 198.51.100.1"));

        Assert.True(store.Forget(mine));

        Assert.Equal(PinCheck.NoPin, Store().Check(mine, Pin()).Result);
        Assert.Equal(PinCheck.Match, Store().Check(other, Pin("198.51.100.1", "IPv4 198.51.100.1")).Result);
        Assert.Contains(mine.ToString(), File.ReadAllText(Path.Combine(_dir, "pins.json.bak")));   // fichier précédent gardé
    }

    [Fact]
    public void File_That_Cannot_Be_Read_Is_Never_Rewritten()
    {
        Guid mine = Guid.NewGuid(), other = Guid.NewGuid();
        var store = Store();
        store.Save(mine, Pin());
        store.Save(other, Pin());
        string path = Path.Combine(_dir, "pins.json");
        string before = File.ReadAllText(path);

        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))   // autre processus : partage refusé
        {
            var check = Assert.Throws<ServerPinStoreUnreadableException>(() => Store().Check(mine, Pin()));   // toujours bloquant
            Assert.False(check.Corrupt);
            var forget = Assert.Throws<ServerPinStoreUnreadableException>(() => Store().Forget(mine));      // rien de réécrit
            Assert.False(forget.Corrupt);
        }

        Assert.Equal(before, File.ReadAllText(path));
        Assert.Equal(PinCheck.Match, Store().Check(other, Pin()).Result);   // empreintes des autres connexions intactes
    }

    [Fact]
    public async Task Short_Sharing_Violation_Is_Retried()
    {
        var id = Guid.NewGuid();
        Store().Save(id, Pin());
        string path = Path.Combine(_dir, "pins.json");

        var held = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        var release = Task.Delay(60).ContinueWith(_ => held.Dispose());
        var result = await Task.Run(() => Store().Check(id, Pin()).Result);   // essais répétés pendant ~400 ms
        await release;
        Assert.Equal(PinCheck.Match, result);
    }

    [Fact]
    public void Missing_Directory_Has_No_Pin()
    {
        var store = new ServerPinStore(Path.Combine(_dir, "absent", "pins.json"));
        Assert.Equal(PinCheck.NoPin, store.Check(Guid.NewGuid(), Pin()).Result);
    }

    [Fact]
    public void Save_Leaves_No_Temporary_File()
    {
        var store = Store();
        store.Save(Guid.NewGuid(), Pin());
        store.Save(Guid.NewGuid(), Pin());
        Assert.Equal(new[] { "pins.json", "pins.json.bak" }, Directory.GetFiles(_dir).Select(Path.GetFileName).Order().ToArray());   // copie de secours, aucun .tmp
    }

    [Fact]
    public void Junction_Directory_Is_Refused()
    {
        Directory.CreateDirectory(_dir);
        string target = Path.Combine(_dir, "target"), link = Path.Combine(_dir, "link");
        Directory.CreateDirectory(target);
        // Jonction : créée sans droits administrateur (mklink /J)
        var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"")
            { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true };
        using (var p = System.Diagnostics.Process.Start(psi)!) p.WaitForExit();
        Assert.True(Directory.Exists(link));

        var store = new ServerPinStore(Path.Combine(link, "pins.json"), secure: true);
        Assert.Throws<UnauthorizedAccessException>(() => store.Check(Guid.NewGuid(), Pin()));
        Assert.Throws<UnauthorizedAccessException>(() => store.Save(Guid.NewGuid(), Pin()));
        Assert.Empty(Directory.GetFiles(target));
    }

    [Fact]
    public void Directory_Created_By_Another_Account_Is_Taken_Back_Or_Refused()
    {
        // Dossier de test créé par le compte courant (comme un utilisateur qui crée ProgramData\FortiVpnClient d'avance).
        // Sans droits administrateur : refus. En administrateur : dossier repris (propriétaire et droits sûrs).
        Directory.CreateDirectory(_dir);
        var store = new ServerPinStore(Path.Combine(_dir, "pins.json"), secure: true);
        try
        {
            store.Check(Guid.NewGuid(), Pin());
            var sec = new DirectoryInfo(_dir).GetAccessControl();
            Assert.True(ServerPinStore.IsTrustedSecurity(sec, requireProtected: true));
        }
        catch (UnauthorizedAccessException) { }
    }

    [Fact]
    public void Directory_Security_Check()
    {
        var safe = ServerPinStore.ProtectedDirectorySecurity();
        safe.SetOwner(new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null));
        Assert.True(ServerPinStore.IsTrustedSecurity(safe, requireProtected: true));

        var users = ServerPinStore.ProtectedDirectorySecurity();
        users.SetOwner(new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null));
        users.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
            new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null),
            System.Security.AccessControl.FileSystemRights.Write, System.Security.AccessControl.AccessControlType.Allow));
        Assert.False(ServerPinStore.IsTrustedSecurity(users, requireProtected: true));

        var userOwned = ServerPinStore.ProtectedDirectorySecurity();
        userOwned.SetOwner(System.Security.Principal.WindowsIdentity.GetCurrent().User!);
        Assert.False(ServerPinStore.IsTrustedSecurity(userOwned, requireProtected: true));
    }

    [Fact]
    public void Identity_Is_Described_Readably()
    {
        Assert.Equal("IPv4 203.0.113.1", ServerPinStore.DescribeIdentity(new byte[] { 1, 0, 0, 0, 203, 0, 113, 1 }));
        Assert.Equal("FQDN vpn.example.com",
            ServerPinStore.DescribeIdentity(new byte[] { 2, 0, 0, 0 }.Concat("vpn.example.com"u8.ToArray()).ToArray()));
        Assert.Equal("ID11 4142", ServerPinStore.DescribeIdentity(new byte[] { 11, 0, 0, 0, 0x41, 0x42 }));
        Assert.Equal("?", ServerPinStore.DescribeIdentity(null));
    }
}

public class AttackDetectorTests
{
    [Fact]
    public void Quiet_Network_Raises_Nothing()
    {
        var d = new AttackDetector();
        Assert.Null(d.Evaluate(0, 0, 0, 0));
        Assert.Null(d.Evaluate(1, 1, 0, 5000));   // 2 rejets : sous le seuil
        Assert.Equal(0, d.AlertCount);
    }

    [Fact]
    public void Burst_Of_Tampered_Or_Replayed_Packets_Raises_An_Alert()
    {
        var d = new AttackDetector();
        d.Evaluate(0, 0, 0, 0);
        var a = d.Evaluate(3, 2, 1, 5000);
        Assert.NotNull(a);
        Assert.Equal((3, 2, 1), (a!.Tampered, a.Replayed, a.ForgedIke));
        Assert.Equal(1, d.AlertCount);
    }

    [Fact]
    public void Alerts_Are_Rate_Limited()
    {
        var d = new AttackDetector();
        Assert.NotNull(d.Evaluate(10, 0, 0, 0));
        Assert.Null(d.Evaluate(20, 0, 0, 5000));                                  // pendant la pause
        Assert.NotNull(d.Evaluate(30, 0, 0, AttackDetector.CooldownMs + 1));      // après la pause
        Assert.Equal(2, d.AlertCount);
    }

    [Fact]
    public void Only_The_Increase_Counts()
    {
        var d = new AttackDetector();
        d.Evaluate(100, 0, 0, 0);                    // ancien cumul déjà signalé
        Assert.Null(d.Evaluate(101, 0, 0, 500_000)); // +1 seulement
    }
}
