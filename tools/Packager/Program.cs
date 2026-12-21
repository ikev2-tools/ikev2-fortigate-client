using System.Formats.Tar;
using System.IO.Compression;
using System.Text;

// Construit les paquets Linux de FortiVpnClient depuis les binaires publiés, sans outil Linux :
//   dotnet run --project tools/Packager -- <dossierLinux> <dossierPackaging> <dossierSortie> <version>
//   -> fortivpnclient_<ver>_amd64.deb         (Debian/Ubuntu)
//   -> fortivpnclient-<ver>-x86_64.pkg.tar.gz (Arch Linux, pacman -U)
// Les permissions Unix (exécutables, 0700 pour le coffre) sont posées précisément via System.Formats.Tar.
// Tout est installé dans /opt/fortivpnclient, avec service systemd, entrée de menu et groupe « fortivpn ».

namespace FortiVpnClient.Packager;

internal static class Program
{
    private const string Pkg = "fortivpnclient";
    private const string Desc = "Client VPN IKEv2 pour FortiGate";

    private static int Main(string[] args)
    {
        if (args.Length < 4) { Console.Error.WriteLine("args: <linuxDir> <packagingDir> <outDir> <version>"); return 1; }
        string linux = args[0], packaging = args[1], outDir = args[2], version = args[3];
        Directory.CreateDirectory(outDir);

        var files = Payload(linux, packaging);
        string deb = Path.Combine(outDir, $"{Pkg}_{version}_amd64.deb");
        BuildDeb(deb, files, version, packaging);
        Console.WriteLine($"Écrit : {deb}  ({new FileInfo(deb).Length / 1024} Ko)");

        string arch = Path.Combine(outDir, $"{Pkg}-{version}-1-x86_64.pkg.tar.gz");
        BuildArch(arch, files, version, packaging);
        Console.WriteLine($"Écrit : {arch}  ({new FileInfo(arch).Length / 1024} Ko)");
        return 0;
    }

    // Un fichier/dossier/lien à installer. Chemins SANS « / » initial.
    private sealed record Item(string Path, TarEntryType Type, UnixFileMode Mode, string? Source = null, string? Link = null);

    private const UnixFileMode M755 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
        | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
    private const UnixFileMode M644 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
    private const UnixFileMode M700 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode Dir755 = M755;

    private static List<Item> Payload(string linux, string packaging)
    {
        string F(string n) => System.IO.Path.Combine(linux, n);
        var items = new List<Item>
        {
            new("opt/", TarEntryType.Directory, Dir755),
            new("opt/fortivpnclient/", TarEntryType.Directory, Dir755),
            new("opt/fortivpnclient/fortivpn", TarEntryType.RegularFile, M755, F("fortivpn")),
            new("opt/fortivpnclient/fortivpn-gui", TarEntryType.RegularFile, M755, F("fortivpn-gui")),
            new("opt/fortivpnclient/libHarfBuzzSharp.so", TarEntryType.RegularFile, M644, F("libHarfBuzzSharp.so")),
            new("opt/fortivpnclient/libSkiaSharp.so", TarEntryType.RegularFile, M644, F("libSkiaSharp.so")),
            new("opt/fortivpnclient/LISEZMOI.txt", TarEntryType.RegularFile, M644, F("LISEZMOI.txt")),
            new("usr/", TarEntryType.Directory, Dir755),
            new("usr/bin/", TarEntryType.Directory, Dir755),
            new("usr/bin/fortivpn", TarEntryType.SymbolicLink, M755, Link: "/opt/fortivpnclient/fortivpn"),
            new("usr/bin/fortivpn-gui", TarEntryType.SymbolicLink, M755, Link: "/opt/fortivpnclient/fortivpn-gui"),
            new("usr/lib/", TarEntryType.Directory, Dir755),
            new("usr/lib/systemd/", TarEntryType.Directory, Dir755),
            new("usr/lib/systemd/system/", TarEntryType.Directory, Dir755),
            new("usr/lib/systemd/system/fortivpnd.service", TarEntryType.RegularFile, M644, F("fortivpnd.service")),
            new("usr/lib/systemd/system/fortivpn@.service", TarEntryType.RegularFile, M644, F("fortivpn@.service")),
            new("usr/share/", TarEntryType.Directory, Dir755),
            new("usr/share/applications/", TarEntryType.Directory, Dir755),
            new("usr/share/applications/fortivpnclient.desktop", TarEntryType.RegularFile, M644, F("fortivpnclient.desktop")),
            new("usr/share/icons/", TarEntryType.Directory, Dir755),
            new("usr/share/icons/hicolor/", TarEntryType.Directory, Dir755),
            new("usr/share/icons/hicolor/256x256/", TarEntryType.Directory, Dir755),
            new("usr/share/icons/hicolor/256x256/apps/", TarEntryType.Directory, Dir755),
            new("usr/share/icons/hicolor/256x256/apps/fortivpnclient.png", TarEntryType.RegularFile, M644, F("fortivpnclient.png")),
            new("etc/", TarEntryType.Directory, Dir755),
            new("etc/xdg/", TarEntryType.Directory, Dir755),
            new("etc/xdg/autostart/", TarEntryType.Directory, Dir755),
            new("etc/xdg/autostart/fortivpnclient.desktop", TarEntryType.RegularFile, M644, F("fortivpnclient-autostart.desktop")),
            new("etc/fortivpnclient/", TarEntryType.Directory, M700),   // coffre des connexions (root only)
        };
        foreach (var i in items)
            if (i.Source is not null && !File.Exists(i.Source))
                throw new FileNotFoundException($"Fichier attendu absent : {i.Source}");
        return items;
    }

    private static long InstalledBytes(List<Item> files) =>
        files.Where(f => f.Source is not null).Sum(f => new FileInfo(f.Source!).Length);

    // ---------------------------------------------------------------- Debian (.deb)

    private static void BuildDeb(string path, List<Item> files, string version, string packaging)
    {
        byte[] data = TarGz(files, prefix: "./");
        long sizeKb = Math.Max(1, InstalledBytes(files) / 1024);

        string control =
            $"Package: {Pkg}\n" +
            $"Version: {version}\n" +
            "Architecture: amd64\n" +
            "Maintainer: FortiVpnClient\n" +
            $"Installed-Size: {sizeKb}\n" +
            "Depends: iproute2, libfontconfig1, libssl3 | libssl3t64 | libssl1.1\n" +
            "Section: net\n" +
            "Priority: optional\n" +
            $"Description: {Desc}\n" +
            " Client VPN IKEv2 (PSK + identifiant/mot de passe EAP) avec interface graphique.\n" +
            " Service systeme (root) et application sans privileges.\n";

        var controlFiles = new List<(string Name, byte[] Content, UnixFileMode Mode)>
        {
            ("./control", Encoding.UTF8.GetBytes(control), M644),
            ("./postinst", ReadScript(packaging, "postinst.sh"), M755),
            ("./prerm", ReadScript(packaging, "prerm.sh"), M755),
            ("./postrm", ReadScript(packaging, "postrm.sh"), M755),
        };
        byte[] controlTar = TarGzBytes(controlFiles);

        using var fs = File.Create(path);
        WriteAr(fs, new (string, byte[])[]
        {
            ("debian-binary", Encoding.ASCII.GetBytes("2.0\n")),
            ("control.tar.gz", controlTar),
            ("data.tar.gz", data),
        });
    }

    // ---------------------------------------------------------------- Arch (.pkg.tar.gz)

    private static void BuildArch(string path, List<Item> files, string version, string packaging)
    {
        long size = InstalledBytes(files);
        string pkginfo =
            $"pkgname = {Pkg}\n" +
            $"pkgver = {version}-1\n" +
            $"pkgdesc = {Desc}\n" +
            "url = https://localhost/\n" +
            $"builddate = {DateTimeOffset.UtcNow.ToUnixTimeSeconds()}\n" +
            "packager = FortiVpnClient\n" +
            $"size = {size}\n" +
            "arch = x86_64\n" +
            "license = custom\n" +
            "depend = iproute2\n" +
            "depend = fontconfig\n" +
            "depend = openssl\n";   // chiffrement .NET sous Linux (libssl)

        // .PKGINFO et .INSTALL en premier (racine), puis les fichiers (sans « / » initial)
        using var fs = File.Create(path);
        using var gz = new GZipStream(fs, CompressionLevel.Optimal);
        using var tw = new TarWriter(gz, TarEntryFormat.Ustar, leaveOpen: false);
        WriteData(tw, ".PKGINFO", Encoding.UTF8.GetBytes(pkginfo), M644);
        WriteData(tw, ".INSTALL", ReadScript(packaging, "arch.install"), M644);
        foreach (var it in files) WriteItem(tw, it, it.Path);
    }

    // ---------------------------------------------------------------- tar.gz

    private static byte[] TarGz(List<Item> files, string prefix)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
        using (var tw = new TarWriter(gz, TarEntryFormat.Ustar, leaveOpen: true))
            foreach (var it in files) WriteItem(tw, it, prefix + it.Path);
        return ms.ToArray();
    }

    private static byte[] TarGzBytes(List<(string Name, byte[] Content, UnixFileMode Mode)> entries)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
        using (var tw = new TarWriter(gz, TarEntryFormat.Ustar, leaveOpen: true))
            foreach (var (name, content, mode) in entries) WriteData(tw, name, content, mode);
        return ms.ToArray();
    }

    private static void WriteItem(TarWriter tw, Item it, string name)
    {
        var entry = new UstarTarEntry(it.Type, name)
        {
            Mode = it.Mode,
            Uid = 0, Gid = 0, UserName = "root", GroupName = "root",
            ModificationTime = DateTimeOffset.UnixEpoch,
        };
        if (it.Type == TarEntryType.SymbolicLink) entry.LinkName = it.Link!;
        else if (it.Type == TarEntryType.RegularFile) entry.DataStream = File.OpenRead(it.Source!);
        tw.WriteEntry(entry);
    }

    private static void WriteData(TarWriter tw, string name, byte[] content, UnixFileMode mode)
    {
        tw.WriteEntry(new UstarTarEntry(TarEntryType.RegularFile, name)
        {
            Mode = mode, Uid = 0, Gid = 0, UserName = "root", GroupName = "root",
            ModificationTime = DateTimeOffset.UnixEpoch,
            DataStream = new MemoryStream(content),
        });
    }

    // Scripts shell : fins de ligne Unix garanties
    private static byte[] ReadScript(string dir, string name) =>
        Encoding.UTF8.GetBytes(File.ReadAllText(Path.Combine(dir, name)).Replace("\r\n", "\n"));

    // ---------------------------------------------------------------- archive « ar » (format .deb)

    private static void WriteAr(Stream s, (string Name, byte[] Data)[] members)
    {
        s.Write(Encoding.ASCII.GetBytes("!<arch>\n"));
        foreach (var (name, data) in members)
        {
            WriteArHeader(s, name, data.Length);
            s.Write(data);
            if ((data.Length & 1) == 1) s.WriteByte((byte)'\n');   // alignement pair
        }
    }

    private static void WriteArHeader(Stream s, string name, int size)
    {
        string Fld(string v, int w) => v.Length >= w ? v[..w] : v.PadRight(w);
        var h = new StringBuilder();
        h.Append(Fld(name, 16));     // nom
        h.Append(Fld("0", 12));      // mtime
        h.Append(Fld("0", 6));       // uid
        h.Append(Fld("0", 6));       // gid
        h.Append(Fld("100644", 8));  // mode
        h.Append(Fld(size.ToString(), 10));
        h.Append("`\n");             // fin d'en-tête
        s.Write(Encoding.ASCII.GetBytes(h.ToString()));
    }
}
