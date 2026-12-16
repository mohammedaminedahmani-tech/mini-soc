<#
.SYNOPSIS
  Génère des événements de test INOFFENSIFS sur win-cible pour prouver la remontée des logs (Axe 1 – M1).
  Ce n'est pas le scénario d'attaque (rôle de M3) : uniquement une vérification de la collecte.
.USAGE
  PowerShell en administrateur : .\99_generate_test_events.ps1
  Puis dans le dashboard, filtrer sur agent.name: WIN-CIBLE et les 15 dernières minutes.
#>
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Continue'
$stamp = Get-Date -Format 'HHmmss'
$user = "m1test$stamp"
Write-Host "Marqueur de ce test : $stamp" -ForegroundColor Yellow

Write-Host "[1] Échecs d'authentification (4625)" -ForegroundColor Cyan
1..5 | ForEach-Object {
  $pw = ConvertTo-SecureString "MauvaisMdp$_!" -AsPlainText -Force
  $cred = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\inexistant_$stamp", $pw)
  try { Start-Process cmd.exe -ArgumentList '/c exit' -Credential $cred -WindowStyle Hidden -ErrorAction Stop } catch { }
}

Write-Host "[2] Création / ajout au groupe / suppression d'un compte (4720, 4732, 4726 ; Sysmon 1)" -ForegroundColor Cyan
$tmpPw = ConvertTo-SecureString ("Tmp!" + [guid]::NewGuid().ToString('N').Substring(0,12)) -AsPlainText -Force
New-LocalUser -Name $user -Password $tmpPw -Description 'Test collecte M1' | Out-Null
$admins = (Get-LocalGroup -SID 'S-1-5-32-544').Name     # « Administrateurs » ou « Administrators »
Add-LocalGroupMember -Group $admins -Member $user
Remove-LocalGroupMember -Group $admins -Member $user
Remove-LocalUser -Name $user

Write-Host "[3] Tâche planifiée créée puis supprimée (4698 ; Sysmon 1 et 11)" -ForegroundColor Cyan
schtasks /create /tn "M1_Test_$stamp" /tr "cmd.exe /c echo test" /sc once /st 23:59 /f | Out-Null
schtasks /delete /tn "M1_Test_$stamp" /f | Out-Null

Write-Host "[4] Requêtes DNS (Sysmon 22)" -ForegroundColor Cyan
Resolve-DnsName "m1-test-$stamp.example.com" -ErrorAction SilentlyContinue | Out-Null
Resolve-DnsName "wazuh.com" -ErrorAction SilentlyContinue | Out-Null

Write-Host "[5] PowerShell Script Block (4104) et connexion réseau PowerShell (Sysmon 3)" -ForegroundColor Cyan
powershell.exe -NoProfile -Command "Write-Output 'M1-SCRIPTBLOCK-$stamp'; try { (New-Object Net.WebClient).DownloadString('http://example.com') | Out-Null } catch {}"

Write-Host "[6] Clé Run créée puis supprimée (Sysmon 13, FIM registre)" -ForegroundColor Cyan
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
New-ItemProperty -Path $run -Name "M1Test$stamp" -Value 'C:\Windows\System32\calc.exe' -Force | Out-Null
Start-Sleep 2
Remove-ItemProperty -Path $run -Name "M1Test$stamp"

Write-Host "`nTerminé. Rechercher dans le dashboard :" -ForegroundColor Green
Write-Host "  agent.name:WIN-CIBLE and data.win.system.eventID:(4625 or 4720 or 4732 or 4698)"
Write-Host "  data.win.eventdata.queryName:*m1-test-$stamp*"
Write-Host "  data.win.eventdata.targetUserName:$user"
Write-Host "Capture : axe1_preuve_windows_$(Get-Date -Format yyyyMMdd).png"
