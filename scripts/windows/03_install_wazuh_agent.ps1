<#
.SYNOPSIS
  Installe et enrôle l'agent Wazuh sur win-cible (Axe 1 – M1).
.PARAMETER Manager
  IP (ou nom) du serveur soc-wazuh. Obligatoire.
.PARAMETER Version
  Version de l'agent : doit être <= à celle du manager (demander à M2 : /var/ossec/bin/wazuh-control info).
.USAGE
  PowerShell en administrateur, depuis la racine du dépôt :
    .\scripts\windows\03_install_wazuh_agent.ps1 -Manager 192.168.1.10 -Version 4.12.0
#>
#Requires -RunAsAdministrator
param(
  [Parameter(Mandatory)][string]$Manager,
  [string]$Version = '4.12.0',
  [string]$AgentName = $env:COMPUTERNAME,
  [string]$Group = 'windows'
)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

Write-Host "[1/5] Test de connectivité vers $Manager" -ForegroundColor Cyan
foreach ($p in 1514, 1515) {
  $t = Test-NetConnection -ComputerName $Manager -Port $p -WarningAction SilentlyContinue
  if (-not $t.TcpTestSucceeded) { throw "Port $p injoignable sur $Manager (pare-feu du manager ?)" }
  Write-Host "  port $p OK"
}

Write-Host "[2/5] Téléchargement de l'agent $Version" -ForegroundColor Cyan
$major = $Version.Split('.')[0]
$msi = Join-Path $env:TEMP "wazuh-agent-$Version-1.msi"
Invoke-WebRequest -Uri "https://packages.wazuh.com/$major.x/windows/wazuh-agent-$Version-1.msi" -OutFile $msi -UseBasicParsing
$sig = Get-AuthenticodeSignature $msi
if ($sig.Status -ne 'Valid') { throw "Signature du MSI invalide : $($sig.Status)" }
Write-Host "  Signé par : $($sig.SignerCertificate.Subject)"

Write-Host "[3/5] Installation et enrôlement (groupe $Group)" -ForegroundColor Cyan
$msiArgs = "/i `"$msi`" /q WAZUH_MANAGER=`"$Manager`" WAZUH_REGISTRATION_SERVER=`"$Manager`" WAZUH_AGENT_NAME=`"$AgentName`" WAZUH_AGENT_GROUP=`"$Group`""
$p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "msiexec a échoué (code $($p.ExitCode))" }

Write-Host "[4/5] Suppression du bloc Security par défaut (remplacé par la requête filtrée de agent.conf)" -ForegroundColor Cyan
$conf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
Copy-Item $conf "$conf.bak" -Force
$xml = Get-Content $conf -Raw
$pattern = '(?s)\s*<localfile>(?:(?!</localfile>).)*?<location>Security</location>(?:(?!</localfile>).)*</localfile>'
$new = [regex]::Replace($xml, $pattern, '')
if ($new -ne $xml) { [IO.File]::WriteAllText($conf, $new); Write-Host "  bloc supprimé (sauvegarde : ossec.conf.bak)" }
else { Write-Host "  aucun bloc Security par défaut trouvé" }

Write-Host "[5/5] Démarrage du service" -ForegroundColor Cyan
Restart-Service WazuhSvc -ErrorAction SilentlyContinue
if ((Get-Service WazuhSvc).Status -ne 'Running') { Start-Service WazuhSvc }
Start-Sleep 10
Get-Service WazuhSvc | Format-Table Name, Status
Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.log' -Tail 15
Write-Host "`nChercher dans le log : 'Connected to the server' et 'agent.conf' (config du groupe reçue)."
Write-Host "Capture : axe1_agent_windows_$(Get-Date -Format yyyyMMdd).png"
