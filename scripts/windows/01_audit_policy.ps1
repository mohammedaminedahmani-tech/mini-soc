<#
.SYNOPSIS
  Active la stratégie d'audit avancée et la journalisation PowerShell sur win-cible (Axe 1 – M1).
.DESCRIPTION
  - Sous-catégories d'audit nécessaires aux règles MITRE de M2 (authentification, comptes,
    processus, tâches planifiées, services).
  - Ligne de commande dans l'événement 4688.
  - Script Block Logging PowerShell (événement 4104).
  - Taille des journaux augmentée pour ne pas perdre d'événements si l'agent est coupé.
  Les GUID sont utilisés pour fonctionner sur un Windows en français comme en anglais.
.USAGE
  PowerShell en administrateur :  .\01_audit_policy.ps1
#>
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

# Sous-catégorie (GUID) => libellé / justification
$subcategories = [ordered]@{
  '{0CCE923F-69AE-11D9-BED3-505054503030}' = 'Credential Validation (4776 – NTLM, brute force)'
  '{0CCE9215-69AE-11D9-BED3-505054503030}' = 'Logon (4624/4625 – T1110, connexions réseau type 3)'
  '{0CCE9216-69AE-11D9-BED3-505054503030}' = 'Logoff (4634/4647 – durée de session)'
  '{0CCE9217-69AE-11D9-BED3-505054503030}' = 'Account Lockout (4740)'
  '{0CCE921B-69AE-11D9-BED3-505054503030}' = 'Special Logon (4672 – privilèges admin)'
  '{0CCE9235-69AE-11D9-BED3-505054503030}' = 'User Account Management (4720/4722/4724/4726/4738 – T1136)'
  '{0CCE9237-69AE-11D9-BED3-505054503030}' = 'Security Group Management (4728/4732/4756 – ajout aux Administrateurs)'
  '{0CCE922B-69AE-11D9-BED3-505054503030}' = 'Process Creation (4688 – double de Sysmon 1, natif)'
  '{0CCE9227-69AE-11D9-BED3-505054503030}' = 'Other Object Access (4698/4702 – tâches planifiées T1053)'
  '{0CCE9211-69AE-11D9-BED3-505054503030}' = 'Security System Extension (4697 – installation de service)'
  '{0CCE922F-69AE-11D9-BED3-505054503030}' = 'Audit Policy Change (4719 – désactivation de l''audit)'
  '{0CCE9244-69AE-11D9-BED3-505054503030}' = 'Detailed File Share (5145 – ADMIN$/IPC$, PsExec)'
  '{0CCE9228-69AE-11D9-BED3-505054503030}' = 'Sensitive Privilege Use (4673/4674)'
}

Write-Host "[1/4] Stratégie d'audit avancée" -ForegroundColor Cyan
foreach ($guid in $subcategories.Keys) {
  auditpol /set /subcategory:"$guid" /success:enable /failure:enable | Out-Null
  Write-Host ("  OK  {0}" -f $subcategories[$guid])
}
# Forcer l'utilisation des sous-catégories (au lieu des catégories héritées)
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy' -Value 1 -PropertyType DWord -Force | Out-Null

Write-Host "[2/4] Ligne de commande dans 4688" -ForegroundColor Cyan
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $k -Force | Out-Null
New-ItemProperty -Path $k -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -PropertyType DWord -Force | Out-Null

Write-Host "[3/4] Journalisation PowerShell (Script Block + Module)" -ForegroundColor Cyan
$ps = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
New-Item -Path "$ps\ScriptBlockLogging" -Force | Out-Null
New-ItemProperty -Path "$ps\ScriptBlockLogging" -Name 'EnableScriptBlockLogging' -Value 1 -PropertyType DWord -Force | Out-Null
New-Item -Path "$ps\ModuleLogging\ModuleNames" -Force | Out-Null
New-ItemProperty -Path "$ps\ModuleLogging" -Name 'EnableModuleLogging' -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path "$ps\ModuleLogging\ModuleNames" -Name '*' -Value '*' -PropertyType String -Force | Out-Null

Write-Host "[4/4] Taille des journaux" -ForegroundColor Cyan
wevtutil sl Security /ms:268435456                              # 256 Mo
wevtutil sl "Microsoft-Windows-PowerShell/Operational" /ms:67108864  # 64 Mo
wevtutil sl System /ms:67108864

Write-Host "`nVérification :" -ForegroundColor Green
auditpol /get /category:* | Select-String -Pattern 'Succ|Success' | Select-Object -First 25
Write-Host "Terminé. Prendre la capture : axe1_auditpol_$(Get-Date -Format yyyyMMdd).png"
