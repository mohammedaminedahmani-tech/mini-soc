# Axe 1 – Infrastructure et Log Management (M1)

## Ordre d'exécution

| # | Où | Commande | Doc |
|---|----|----------|-----|
| 1 | toutes les VM | réseau, NTP, snapshots | `docs/installation_reseau_vm.md` |
| 2 | dvwa-web | `sudo bash scripts/linux/03_deploy_dvwa.sh` | idem |
| 3 | win-cible | `.\scripts\windows\01_audit_policy.ps1` | `docs/politique_journalisation.md` |
| 4 | win-cible | `.\scripts\windows\02_install_sysmon.ps1` | idem |
| 5 | dvwa-web, kali-att | `sudo bash scripts/linux/01_install_auditd.sh` | idem |
| 6 | soc-wazuh (avec M2) | `sudo bash scripts/manager/setup_agent_groups.sh` | `docs/architecture.md` |
| 7 | win-cible | `.\scripts\windows\03_install_wazuh_agent.ps1 -Manager <IP> -Version <version manager>` | |
| 8 | dvwa-web | `sudo bash scripts/linux/02_install_wazuh_agent.sh <IP> linux,dvwa <version>` | |
| 9 | kali-att | `sudo bash scripts/linux/02_install_wazuh_agent.sh <IP> linux <version>` | |
| 10 | soc-wazuh (avec M2) | `sudo bash scripts/manager/enable_archives.sh` | `docs/normalisation.md` |
| 11 | toutes | `99_generate_test_events` puis `scripts/verify/verify_logs.sh` | `docs/preuves_et_captures.md` |

Sous Windows, si l'exécution de scripts est bloquée :
`Set-ExecutionPolicy -Scope Process Bypass` (uniquement pour la fenêtre en cours).

## Contenu

```
configs/sysmon/sysmonconfig-minisoc.xml     configuration Sysmon
configs/auditd/minisoc.rules                règles Auditd
configs/wazuh/shared/{windows,linux,dvwa}/  configuration centralisée des agents
configs/dvwa/docker-compose.yml             DVWA
rules/m1_filtrage_bruit.xml                 filtrage du bruit côté manager (ID 100900-100949)
scripts/windows/  scripts/linux/  scripts/manager/  scripts/verify/  scripts/normalisation/
docs/   architecture, politique de journalisation, normalisation, preuves
rapport/M1_*.md                             introduction + chapitre 1
ppt/M1_slides_1-5.md                        contenu des slides 1 à 5
```

## Pour les autres membres

- **M2** : noms des champs → `docs/normalisation.md` §4 ; plage d'ID 100900-100949 réservée à M1.
- **M3** : champs de matching IoC → `related.ip`, `related.hash`, `related.hosts`, `url.original` (sortie ECS) ; hachages MD5/SHA256 dans `win.eventdata.hashes`.
- **M4** : export ECS pour la chronologie → `scripts/normalisation/wazuh_to_ecs.py`.
