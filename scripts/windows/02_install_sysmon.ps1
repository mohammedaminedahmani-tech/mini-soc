<#
.SYNOPSIS
  Installe (ou met à jour) Sysmon sur win-cible avec la configuration du mini-SOC (Axe 1 – M1).
.PARAMETER Profile
  minisoc (défaut) : configs\sysmon\sysmonconfig-minisoc.xml (allégée et ciblée MITRE du projet)
  swift            : configuration SwiftOnSecurity officielle (référence, plus volumineuse)
.USAGE
  PowerShell en administrateur, depuis la racine du dépôt :
    .\scripts\windows\02_install_sysmon.ps1
    .\scripts\windows\02_install_sysmon.ps1 -Profile swift
#>
#Requires -RunAsAdministrator
param([ValidateSet('minisoc','swift')][string]$Profile = 'minisoc')
$ErrorActionPreference = 'Stop'
# PowerShell 5.1 : la barre de progression ralentit énormément Invoke-WebRequest
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$work = 'C:\Tools\Sysmon'
New-Item -ItemType Directory -Path $work -Force | Out-Null

Write-Host "[1/4] Téléchargement de Sysmon (Microsoft Sysinternals)" -ForegroundColor Cyan
$zip = Join-Path $work 'Sysmon.zip'
Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing
Expand-Archive -Path $zip -DestinationPath $work -Force
$sig = Get-AuthenticodeSignature (Join-Path $work 'Sysmon64.exe')
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft') {
  throw "Signature de Sysmon64.exe invalide : $($sig.Status)"
}
Write-Host "  Signature Microsoft valide."

Write-Host "[2/4] Configuration : $Profile" -ForegroundColor Cyan
$cfg = Join-Path $work 'sysmonconfig.xml'
if ($Profile -eq 'swift') {
  Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml' -OutFile $cfg -UseBasicParsing
} else {
  Copy-Item (Join-Path $repoRoot 'configs\sysmon\sysmonconfig-minisoc.xml') $cfg -Force
}

Write-Host "[3/4] Installation / mise à jour" -ForegroundColor Cyan
$sysmon = Join-Path $work 'Sysmon64.exe'
if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) {
  & $sysmon -c $cfg
} else {
  & $sysmon -accepteula -i $cfg
}
# Journal Sysmon : 128 Mo
wevtutil sl "Microsoft-Windows-Sysmon/Operational" /ms:134217728

Write-Host "[4/4] Vérification" -ForegroundColor Cyan
Get-Service Sysmon64 | Format-Table Name, Status, StartType
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5 |
  Format-Table TimeCreated, Id, @{n='Message';e={($_.Message -split "`n")[0]}} -AutoSize
Write-Host "Terminé. Capture : axe1_sysmon_install_$(Get-Date -Format yyyyMMdd).png"
