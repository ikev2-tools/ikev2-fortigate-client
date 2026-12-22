# Publie une version sur GitHub : tag vX.Y.Z + page Release avec les binaires de dist\ et leurs empreintes SHA-256.
#
#   .\publish.ps1                 # construit dist\ (tests compris)
#   .\release.ps1 1.2.0           # crée le tag v1.2.0, la Release et y attache les binaires
#
# Les notes de version sont prises dans CHANGELOG.md (section « ## [1.2.0] »).
# Les binaires ne sont jamais commités : ils sont seulement attachés à la Release.
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [switch]$Draft
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$dist = Join-Path $root 'dist'
$tag = "v$Version"

$gh = (Get-Command gh -ErrorAction SilentlyContinue).Source
if (-not $gh) { $gh = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\GitHub.cli_*\bin\gh.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName }
if (-not $gh) { throw "GitHub CLI (gh) introuvable : winget install GitHub.cli puis gh auth login" }

# --- vérifications : arbre propre, poussé, version cohérente
if (git -C $root status --porcelain) { throw "Des modifications ne sont pas commitées." }
git -C $root fetch --quiet origin
if ((git -C $root rev-parse HEAD) -ne (git -C $root rev-parse '@{u}')) { throw "La branche n'est pas poussée (git push d'abord)." }
$csproj = Get-Content (Join-Path $root 'src\FortiVpnClient.App\FortiVpnClient.App.csproj') -Raw
if ($csproj -notmatch "<Version>$([regex]::Escape($Version))</Version>") { throw "La version de l'application n'est pas $Version." }

# --- notes de version depuis CHANGELOG.md
$changelog = Get-Content (Join-Path $root 'CHANGELOG.md') -Raw -Encoding UTF8
$m = [regex]::Match($changelog, "(?ms)^## \[$([regex]::Escape($Version))\][^\n]*\n(.*?)(?=^## \[|\z)")
if (-not $m.Success) { throw "Aucune section « ## [$Version] » dans CHANGELOG.md." }

# --- binaires, nommés avec la version
$out = Join-Path $root "artifacts\release\$tag"
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory $out | Out-Null

$assets = [ordered]@{
    "FortiVpnClient-$Version-windows-portable.zip"      = Join-Path $dist 'windows\FortiVpnClient-portable.zip'
    "fortivpnclient_${Version}_amd64.deb"               = Join-Path $dist "linux\fortivpnclient_${Version}_amd64.deb"
    "fortivpnclient-$Version-1-x86_64.pkg.tar.gz"       = Join-Path $dist "linux\fortivpnclient-$Version-1-x86_64.pkg.tar.gz"
    "fortivpnclient-$Version-linux-x64.tar.gz"          = Join-Path $dist 'linux\fortivpnclient-linux-x64.tar.gz'
}
foreach ($name in $assets.Keys) {
    if (-not (Test-Path $assets[$name])) { throw "Fichier manquant : $($assets[$name]) (lancer .\publish.ps1)" }
    Copy-Item $assets[$name] (Join-Path $out $name)
}
Compress-Archive -Path (Join-Path $dist 'windows\installable\*') -DestinationPath (Join-Path $out "FortiVpnClient-$Version-windows-installer.zip")

$sums = Get-ChildItem $out -File | Sort-Object Name | ForEach-Object {
    '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Name
}
$sumsPath = Join-Path $out 'SHA256SUMS.txt'
[IO.File]::WriteAllLines($sumsPath, $sums)

# --- signature de SHA256SUMS.txt (clé hors ligne de ce poste, voir tools\ReleaseSigner) : sans elle, l'application
#     refuse la mise à jour. Puis contrôle avec les clés de confiance intégrées à l'application.
$signer = Join-Path $root 'tools\ReleaseSigner\ReleaseSigner.csproj'
& dotnet run --project $signer -c Release -- sign $sumsPath
if ($LASTEXITCODE) { throw "Signature de SHA256SUMS.txt impossible (clé absente ? voir tools\ReleaseSigner)." }
& dotnet run --project $signer -c Release --no-build -- verify $sumsPath "$sumsPath.sig"
if ($LASTEXITCODE) { throw "La signature de SHA256SUMS.txt n'est pas acceptée par les clés intégrées à l'application." }

$notes = Join-Path $out 'NOTES.md'
$body = $m.Groups[1].Value.Trim() + "`n`n---`n**Vérifier un téléchargement** : comparer avec ``SHA256SUMS.txt`` (``Get-FileHash fichier`` sous Windows, ``sha256sum -c SHA256SUMS.txt`` sous Linux). ``SHA256SUMS.txt`` est signé (``SHA256SUMS.txt.sig``, voir « Signed updates » dans le README)."
[IO.File]::WriteAllText($notes, $body, (New-Object Text.UTF8Encoding $false))

# --- tag + Release
if (-not (git -C $root tag --list $tag)) {
    git -C $root tag -a $tag -m "FortiVpnClient $Version"
    $ErrorActionPreference = 'Continue'
    git -C $root push --quiet origin $tag 2>&1 | Out-Null
    $ErrorActionPreference = 'Stop'
    if ($LASTEXITCODE) { throw "Impossible de pousser le tag $tag." }
}
$files = Get-ChildItem $out -File | Where-Object Name -ne 'NOTES.md' | ForEach-Object FullName
$ghArgs = @('release', 'create', $tag) + $files + @('--title', "FortiVpnClient $Version", '--notes-file', $notes, '--verify-tag')
if ($Draft) { $ghArgs += '--draft' }
& $gh @ghArgs
if ($LASTEXITCODE) { throw "gh release create a échoué." }
Write-Host "Release $tag publiée." -ForegroundColor Green
