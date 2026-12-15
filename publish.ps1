# Construit les versions à distribuer de FortiVpnClient dans .\dist
#
#   powershell -ExecutionPolicy Bypass -File .\publish.ps1
#
# Résultat :
#   dist\installable\                 application + service Windows + install.ps1
#                                     (après installation : plus de demande admin, icône près de l'horloge)
#   dist\FortiVpnClient-portable.zip  application seule, sans installation
#                                     (demande les droits admin à chaque lancement)
#   dist\fortivpnclient-linux-x64.tar.gz  version Linux générique (commande + GUI + install.sh)
#   dist\fortivpnclient_<version>_amd64.deb   paquet Debian/Ubuntu  (sudo apt install ./…)
#   dist\fortivpnclient-<version>-1-x86_64.pkg.tar.gz  paquet Arch   (sudo pacman -U …)
#
# Aucun .NET à installer sur le PC cible (runtime inclus). Les DLL natives (WPF, wintun.dll) restent à
# côté de l'exe, sans extraction dans %TEMP%.

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$dist = Join-Path $root 'dist'
$installable = Join-Path $dist 'installable'
$portable = Join-Path $dist 'portable'
# Version unique : celle de l'application (src\FortiVpnClient.App\FortiVpnClient.App.csproj)
$version = ([xml](Get-Content (Join-Path $root 'src\FortiVpnClient.App\FortiVpnClient.App.csproj'))).Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw "Version introuvable dans FortiVpnClient.App.csproj" }
# Le service vérifie, avant une mise à jour intégrée, que l'application ET le service téléchargés portent la version publiée
$serviceVersion = ([xml](Get-Content (Join-Path $root 'src\FortiVpnClient.Service\FortiVpnClient.Service.csproj'))).Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
if ($serviceVersion -ne $version) { throw "Version du service ($serviceVersion) différente de celle de l'application ($version) : FortiVpnClient.Service.csproj à mettre à jour." }

Write-Host "Tests..." -ForegroundColor Magenta
dotnet test (Join-Path $root 'FortiVpnClient.sln') -c Release --nologo -v quiet
if ($LASTEXITCODE -ne 0) { throw "Des tests échouent : publication annulée." }

if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }

function Publish-Project($project, $output) {
    dotnet publish (Join-Path $root $project) `
        -c Release -r win-x64 --self-contained true `
        -p:PublishSingleFile=true `
        -p:IncludeNativeLibrariesForSelfExtract=false `
        -p:EnableCompressionInSingleFile=true `
        -p:DebugType=none `
        -p:SatelliteResourceLanguages=fr `
        -o $output --nologo
    if ($LASTEXITCODE -ne 0) { throw "Échec de la publication de $project." }
}

function Assert-Wintun($folder) {
    $wintun = Join-Path $folder 'wintun.dll'
    if (-not (Test-Path $wintun)) { throw "wintun.dll absent de $folder." }
    $sig = Get-AuthenticodeSignature $wintun
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notlike '*WireGuard LLC*') {
        throw "wintun.dll n'a pas une signature WireGuard valide ($folder)."
    }
}

Write-Host "Publication de l'application..." -ForegroundColor Magenta
Publish-Project 'src\FortiVpnClient.App\FortiVpnClient.App.csproj' $installable
Write-Host "Publication du service..." -ForegroundColor Magenta
Publish-Project 'src\FortiVpnClient.Service\FortiVpnClient.Service.csproj' $installable
Copy-Item (Join-Path $root 'install.ps1') $installable

foreach ($f in 'FortiVpnClient.exe', 'FortiVpnClient.Service.exe') {
    if (-not (Test-Path (Join-Path $installable $f))) { throw "$f absent." }
}
Assert-Wintun $installable

# Version portable : l'application seule (pas de service ni de script d'installation)
New-Item -ItemType Directory -Path $portable | Out-Null
Get-ChildItem $installable -File |
    Where-Object { $_.Name -notin 'FortiVpnClient.Service.exe', 'install.ps1' } |
    Copy-Item -Destination $portable
Set-Content -Path (Join-Path $portable 'LISEZMOI.txt') -Encoding UTF8 -Value @'
FortiVpnClient, version portable
================================

Aucune installation : dézippe le dossier où tu veux, puis double-clique sur FortiVpnClient.exe.
Windows demande les droits administrateur à chaque lancement (nécessaires pour créer la connexion VPN).

Pour ne plus avoir cette demande et avoir l'icône près de l'horloge au démarrage de Windows,
utilise plutôt la version installable (install.ps1).

Conseil sécurité : garde ce dossier dans un endroit où seul toi peux écrire (pas sur un partage réseau).
'@
Assert-Wintun $portable
Compress-Archive -Path (Join-Path $portable '*') -DestinationPath (Join-Path $dist 'FortiVpnClient-portable.zip')
Remove-Item $portable -Recurse -Force

# Version Linux (x86-64) : commande « fortivpn » + service systemd + install.sh, dans un .tar.gz
Write-Host "Publication de la version Linux..." -ForegroundColor Magenta
$linuxName = 'fortivpnclient-linux-x64'
$linux = Join-Path $dist "linux\$linuxName"
dotnet publish (Join-Path $root 'src\FortiVpnClient.Cli\FortiVpnClient.Cli.csproj') `
    -c Release -r linux-x64 --self-contained true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=false `
    -p:EnableCompressionInSingleFile=true `
    -p:DebugType=none `
    -o $linux --nologo
if ($LASTEXITCODE -ne 0) { throw "Échec de la publication Linux." }
# Application graphique Avalonia, dans le même dossier (ses bibliothèques natives Skia/HarfBuzz restent à côté)
dotnet publish (Join-Path $root 'src\FortiVpnClient.Desktop\FortiVpnClient.Desktop.csproj') `
    -c Release -r linux-x64 --self-contained true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=false `
    -p:EnableCompressionInSingleFile=true `
    -p:DebugType=none `
    -o $linux --nologo
if ($LASTEXITCODE -ne 0) { throw "Échec de la publication de l'application Linux." }
foreach ($f in 'fortivpn', 'fortivpn-gui', 'install.sh', 'fortivpn@.service', 'fortivpnd.service',
               'fortivpnclient.desktop', 'fortivpnclient-autostart.desktop', 'fortivpnclient.png', 'LISEZMOI.txt') {
    if (-not (Test-Path (Join-Path $linux $f))) { throw "$f absent de la version Linux." }
}
if (Test-Path (Join-Path $linux 'wintun.dll')) { throw "wintun.dll ne doit pas être dans la version Linux." }
$tarball = Join-Path $dist "$linuxName.tar.gz"
& (Join-Path $env:SystemRoot 'System32\tar.exe') -czf $tarball -C (Join-Path $dist 'linux') $linuxName
if ($LASTEXITCODE -ne 0) { throw "Échec de la création de $tarball." }

# Paquets natifs Debian (.deb) et Arch (.pkg.tar.gz), construits depuis les mêmes binaires
Write-Host "Paquets Linux (.deb, Arch)..." -ForegroundColor Magenta
dotnet run --project (Join-Path $root 'tools\Packager\Packager.csproj') -c Release -- `
    $linux (Join-Path $root 'packaging') $dist $version
if ($LASTEXITCODE -ne 0) { throw "Échec de la création des paquets Linux." }
$deb = Join-Path $dist "fortivpnclient_${version}_amd64.deb"
$arch = Join-Path $dist "fortivpnclient-$version-1-x86_64.pkg.tar.gz"
foreach ($p in $deb, $arch) { if (-not (Test-Path $p)) { throw "Paquet manquant : $p." } }
# Instructions d'installation et sources PKGBUILD (pour makepkg) à côté des paquets
Copy-Item (Join-Path $root 'packaging\LISEZMOI-paquets.txt') $dist -Force
Copy-Item (Join-Path $root 'packaging\PKGBUILD') $dist -Force
Copy-Item (Join-Path $root 'packaging\arch.install') $dist -Force

Remove-Item (Join-Path $dist 'linux') -Recurse -Force

# Rangement : dist\windows\ (postes Windows) et dist\linux\ (postes Linux) — un fichier par plateforme
$winDir = Join-Path $dist 'windows'
$linuxDir = Join-Path $dist 'linux'
New-Item -ItemType Directory -Path $winDir, $linuxDir -Force | Out-Null
$portableZip = Join-Path $dist 'FortiVpnClient-portable.zip'
Move-Item $installable (Join-Path $winDir 'installable') -Force
Move-Item $portableZip $winDir -Force
foreach ($p in $tarball, $deb, $arch,
    (Join-Path $dist 'LISEZMOI-paquets.txt'), (Join-Path $dist 'PKGBUILD'), (Join-Path $dist 'arch.install')) {
    Move-Item $p $linuxDir -Force
}
$installable = Join-Path $winDir 'installable'

Write-Host ""
Write-Host "=== Windows (dossier dist\windows) ===" -ForegroundColor Cyan
Write-Host ("  installable\                   (install.ps1)  {0:N0} Mo" -f ((Get-ChildItem $installable -Recurse | Measure-Object Length -Sum).Sum / 1MB))
Write-Host ("  FortiVpnClient-portable.zip    {0:N0} Mo" -f ((Get-Item (Join-Path $winDir 'FortiVpnClient-portable.zip')).Length / 1MB))
Write-Host "=== Linux (dossier dist\linux) ===" -ForegroundColor Cyan
Write-Host ("  {1,-42} (Debian/Ubuntu)  {0:N0} Mo" -f ((Get-Item (Join-Path $linuxDir (Split-Path $deb -Leaf))).Length / 1MB), (Split-Path $deb -Leaf))
Write-Host ("  {1,-42} (Arch)           {0:N0} Mo" -f ((Get-Item (Join-Path $linuxDir (Split-Path $arch -Leaf))).Length / 1MB), (Split-Path $arch -Leaf))
Write-Host  "  fortivpnclient-linux-x64.tar.gz + PKGBUILD  (annexes)"
