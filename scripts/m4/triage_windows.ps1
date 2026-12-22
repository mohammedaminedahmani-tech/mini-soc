# Mini-SOC - Triage forensique rapide (WIN-CIBLE)
# Lancer dans PowerShell EN ADMINISTRATEUR :
# Le script collecte des informations ; il ne modifie pas la configuration du poste.
param([int]$Heures = 24)

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host "Relancez PowerShell en administrateur." -ForegroundColor Red; exit 1 }

$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$out = Join-Path $env:USERPROFILE "Desktop\triage_${env:COMPUTERNAME}_$stamp"
New-Item -ItemType Directory -Path $out | Out-Null
$debut = (Get-Date).AddHours(-$Heures)

function Collecte($nom, [scriptblock]$bloc) {
    Write-Host "Collecte : $nom"
    try { & $bloc | Export-Csv "$out\$nom.csv" -NoTypeInformation -Encoding UTF8 }
    catch { "$nom : $($_.Exception.Message)" | Add-Content "$out\erreurs.txt" }
}

# Donnees volatiles d'abord
Collecte "01_connexions" {
    Get-NetTCPConnection | Select-Object State, LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess,
        @{n='Processus';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}}
}
Collecte "02_processus" {
    Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate
}
Collecte "03_cache_dns" { Get-DnsClientCache | Select-Object Entry, Data, TimeToLive }

# Comptes et persistance
Collecte "04_comptes_locaux" { Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, SID }
Collecte "05_administrateurs" { Get-LocalGroupMember -SID "S-1-5-32-544" | Select-Object Name, ObjectClass, PrincipalSource }
Collecte "06_taches_planifiees" {
    Get-ScheduledTask | Select-Object TaskName, TaskPath, State, Author, Date,
        @{n='Action';e={($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; '}}
}
Collecte "07_services" { Get-CimInstance Win32_Service | Select-Object Name, State, StartMode, PathName, StartName }
Collecte "08_cles_run" {
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
        $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
        if ($p) { $p.PSObject.Properties | Where-Object Name -notlike 'PS*' |
            Select-Object @{n='Cle';e={$k}}, Name, Value }
    }
}

# Chronologie des evenements
$sources = @(
    @{ LogName = 'Security'; Id = 4624,4625,4672,4688,4720,4732 },
    @{ LogName = 'System'; Id = 7045 },
    @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1,3,11,22 }
)
Collecte "09_chronologie" {
    $(foreach ($s in $sources) {
        $filtre = $s.Clone(); $filtre.StartTime = $debut
        Get-WinEvent -FilterHashtable $filtre -MaxEvents 3000 -ErrorAction SilentlyContinue
    }) | Sort-Object TimeCreated | Select-Object TimeCreated, LogName, Id,
        @{n='Message';e={ $_.Message -replace "\r?\n", " | " }}
}

# Preuves brutes
Write-Host "Export des journaux bruts"
wevtutil epl Security "$out\Security.evtx"
wevtutil epl System "$out\System.evtx"
wevtutil epl "Microsoft-Windows-Sysmon/Operational" "$out\Sysmon.evtx"
netsh advfirewall firewall show rule name="WAZUH ACTIVE RESPONSE BLOCKED IP" | Out-File "$out\regle_blocage.txt"
$arLog = "C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"
if (Test-Path $arLog) { Copy-Item $arLog "$out\active-responses.log" }

# Integrite des preuves : empreinte SHA256 de chaque fichier
# Toutes les empreintes sont calculees AVANT de creer le CSV, pour qu'il ne se lise pas lui-meme
$empreintes = @(Get-ChildItem $out -File | Get-FileHash -Algorithm SHA256 |
    Select-Object Hash, @{n='Fichier';e={Split-Path $_.Path -Leaf}})
$empreintes | Export-Csv "$out\00_empreintes_sha256.csv" -NoTypeInformation -Encoding UTF8

Compress-Archive -Path "$out\*" -DestinationPath "$out.zip"
Write-Host "Termine : $out.zip" -ForegroundColor Green
