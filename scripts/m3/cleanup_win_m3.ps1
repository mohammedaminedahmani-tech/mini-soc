net user intrus_m3 /delete
schtasks /delete /tn "SysUpdater_M3" /f
Remove-Item "HKCU:\Software\Classes\ms-settings" -Recurse -Force -ErrorAction SilentlyContinue
