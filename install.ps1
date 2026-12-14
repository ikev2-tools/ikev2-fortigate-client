# Installe (ou met à jour) FortiVpnClient : copie dans Program Files, service Windows, raccourci menu
# Démarrer et lancement automatique de l'icône à l'ouverture de session.
# À lancer depuis le dossier dist\installable (il demande les droits administrateur tout seul) :
#
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
#   powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
#
# C'est la seule fois où les droits administrateur sont demandés : ensuite l'application s'ouvre comme
# n'importe quelle autre, et c'est le service (compte Système) qui fait le travail admin.
# Program Files : seul un administrateur peut y modifier les fichiers (le service tourne en Système).
# Les connexions et secrets (coffre Windows de l'utilisateur) ne sont jamais touchés par ce script.

param([switch]$Uninstall)

$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).
    IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Pas administrateur : on se relance en administrateur (une seule confirmation Windows), fenêtre gardée ouverte
if (-not $isAdmin) {
    Write-Host "Demande des droits administrateur..."
    $relaunch = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', $PSCommandPath)
    if ($Uninstall) { $relaunch += '-Uninstall' }
    try { Start-Process powershell -Verb RunAs -ArgumentList $relaunch }
    catch { Write-Host "Installation annulée (droits administrateur refusés)." -ForegroundColor Yellow }
    return
}

$serviceName = 'FortiVpnClientService'
$target      = Join-Path $env:ProgramFiles 'FortiVpnClient'
$shortcut    = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'FortiVpnClient.lnk'
$runKey      = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'

function Stop-Everything {
    Get-Process FortiVpnClient -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Host "Fermeture de l'application ouverte..."
        $_.CloseMainWindow() | Out-Null
        Start-Sleep -Seconds 2
        if (-not $_.HasExited) { $_.Kill() }
    }
    $svc = Get-Service $serviceName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne 'Stopped') {
        Write-Host "Arrêt du service (déconnexion propre)..."
        Stop-Service $serviceName -Force
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(40))
    }
}

function Remove-ServiceEntry {
    if (Get-Service $serviceName -ErrorAction SilentlyContinue) {
        sc.exe delete $serviceName | Out-Null
        for ($i = 0; $i -lt 20 -and (Get-Service $serviceName -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
    }
}

Stop-Everything

if ($Uninstall) {
    Remove-ServiceEntry
    Remove-ItemProperty -Path $runKey -Name 'FortiVpnClient' -ErrorAction SilentlyContinue
    if (Test-Path $shortcut) { Remove-Item $shortcut -Force }
    if (Test-Path $target) { Remove-Item $target -Recurse -Force }
    Write-Host "FortiVpnClient désinstallé (tes connexions restent dans le coffre Windows)." -ForegroundColor Green
    return
}

$source = $PSScriptRoot
foreach ($f in 'FortiVpnClient.exe', 'FortiVpnClient.Service.exe', 'wintun.dll') {
    if (-not (Test-Path (Join-Path $source $f))) {
        throw "$f introuvable à côté de ce script : lance-le depuis le dossier dist\installable."
    }
}

# wintun.dll est chargé par le service (compte Système) : seule la DLL officielle, signée par WireGuard LLC,
# est acceptée (même contrôle que publish.ps1). Un dossier d'installation modifié est refusé.
$wintunSig = Get-AuthenticodeSignature (Join-Path $source 'wintun.dll')
if ($wintunSig.Status -ne 'Valid' -or $null -eq $wintunSig.SignerCertificate -or
    $wintunSig.SignerCertificate.Subject -notlike '*WireGuard LLC*') {
    throw "wintun.dll n'a pas une signature WireGuard LLC valide ($($wintunSig.Status)) : installation refusée."
}

# Dossier des données de la machine (empreintes des FortiGate, lues par le service) : créé ici, avant tout
# autre programme, avec des droits protégés (Système et Administrateurs seulement, propriétaire Administrateurs).
# ProgramData est ouvert en écriture aux utilisateurs : un dossier créé d'avance par un autre compte est repris
# et vidé (son contenu n'est pas digne de confiance) ; un lien (jonction) à cet endroit est supprimé.
function Protect-DataDirectory {
    $dataDir = Join-Path $env:ProgramData 'FortiVpnClient'
    $system  = New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'
    $admins  = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'

    if (Test-Path -LiteralPath $dataDir) {
        $item = Get-Item -LiteralPath $dataDir -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            Write-Host "Lien suspect supprimé : $dataDir" -ForegroundColor Yellow
            [IO.Directory]::Delete($dataDir, $false)   # supprime le lien lui-même, jamais sa cible
        }
    }

    $untrusted = $false
    if (Test-Path -LiteralPath $dataDir) {
        $owner = $null
        try { $owner = (Get-Acl -LiteralPath $dataDir).GetOwner([Security.Principal.SecurityIdentifier]) } catch { }
        if ($null -eq $owner -or -not ($owner.Equals($system) -or $owner.Equals($admins))) {
            $untrusted = $true
            Write-Host "Dossier $dataDir créé par un autre compte : repris et vidé." -ForegroundColor Yellow
            takeown.exe /F $dataDir /A | Out-Null
        }
    } else {
        New-Item -ItemType Directory -Path $dataDir | Out-Null
    }

    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetOwner($admins)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $system, $admins) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl',
            'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    Set-Acl -LiteralPath $dataDir -AclObject $acl

    if ($untrusted) {
        Get-ChildItem -LiteralPath $dataDir -Force | ForEach-Object {
            if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { $_.Delete() }   # le lien seul
            else { Remove-Item -LiteralPath $_.FullName -Recurse -Force }
        }
    }
}
Protect-DataDirectory

# Fichiers (remplace l'ancienne version)
Remove-ServiceEntry
if (Test-Path $target) { Remove-Item $target -Recurse -Force }
New-Item -ItemType Directory -Path $target | Out-Null
Get-ChildItem $source -File | Where-Object Name -ne 'install.ps1' | Copy-Item -Destination $target

# Service Windows : démarrage automatique, compte Système, redémarrage en cas de plantage
$exe = Join-Path $target 'FortiVpnClient.Service.exe'
New-Service -Name $serviceName -BinaryPathName "`"$exe`"" -DisplayName 'FortiVpnClient' `
    -Description 'Tunnel VPN IKEv2 de FortiVpnClient (piloté par l''application FortiVpnClient).' `
    -StartupType Automatic | Out-Null
sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
Start-Service $serviceName

# Raccourci menu Démarrer (tous les utilisateurs)
$shell = New-Object -ComObject WScript.Shell
$lnk = $shell.CreateShortcut($shortcut)
$lnk.TargetPath = Join-Path $target 'FortiVpnClient.exe'
$lnk.WorkingDirectory = $target
$lnk.Description = 'Client VPN IKEv2 pour FortiGate'
$lnk.Save()

# Icône près de l'horloge à l'ouverture de session (sans se connecter tout seul)
Set-ItemProperty -Path $runKey -Name 'FortiVpnClient' -Value "`"$(Join-Path $target 'FortiVpnClient.exe')`" --tray"

Write-Host "Installé dans $target" -ForegroundColor Green
Write-Host "Service : $((Get-Service $serviceName).Status)" -ForegroundColor Green
Write-Host "Ouvre FortiVpnClient depuis le menu Démarrer (plus aucune demande admin)." -ForegroundColor Green
