# Preuves de fonctionnement – Axe 1 (M1)

Livrable demandé : « preuve que les logs remontent dans le SIEM ».
Nommage des captures : `axe1_<etape>_<AAAAMMJJ>.png`, rangées dans `docs/captures/`.

## 1. Procédure de preuve (à refaire avant la démo)

1. Sur `soc-wazuh` : `sudo bash scripts/verify/verify_logs.sh` → les 3 agents sont **Active**.
2. Sur `win-cible` : `.\scripts\windows\99_generate_test_events.ps1` (noter le marqueur affiché).
3. Sur `dvwa-web` et `kali-att` : `sudo bash scripts/linux/99_generate_test_events.sh`.
4. Dashboard Wazuh → *Threat Hunting / Discover*, 15 dernières minutes, requêtes ci-dessous.
5. Relancer `verify_logs.sh` : chaque source (`EventChannel`, `audit.log`, `access.log`...) a un horodatage récent.

## 2. Requêtes de vérification (dashboard, langage DQL)

| Ce qu'on prouve | Requête | Résultat attendu |
|-----------------|---------|------------------|
| Échecs de connexion Windows | `agent.name:WIN-CIBLE and data.win.system.eventID:4625` | 5 événements au marqueur du test |
| Gestion de comptes | `data.win.system.eventID:(4720 or 4732 or 4726)` | création, ajout Administrateurs, suppression |
| Tâche planifiée | `data.win.system.eventID:4698` | tâche `M1_Test_<marqueur>` |
| Sysmon processus | `data.win.system.providerName:Microsoft-Windows-Sysmon and data.win.system.eventID:1` | lignes de commande `schtasks`, `net`... |
| Sysmon DNS | `data.win.eventdata.queryName:*m1-test*` | requête DNS du test |
| PowerShell 4104 | `data.win.system.eventID:4104 and data.win.eventdata.scriptBlockText:*M1-SCRIPTBLOCK*` | bloc de script |
| Auditd | `agent.name:dvwa-web and data.audit.key:(identity or user_mgmt or cron)` | création de compte, cron |
| Apache DVWA | `agent.name:dvwa-web and rule.groups:web` | requêtes SQLi / 404 |
| FIM | `rule.groups:syscheck` | modification de `/etc/passwd`, clé Run |

## 3. Captures à produire pour le rapport et les slides

| # | Fichier | Contenu |
|---|---------|---------|
| 1 | `axe1_reseau_ping_<date>.png` | Ping entre VM / `tailscale status` |
| 2 | `axe1_dvwa_login_<date>.png` | Page de login DVWA depuis Kali |
| 3 | `axe1_auditpol_<date>.png` | Sortie de `auditpol /get /category:*` |
| 4 | `axe1_sysmon_install_<date>.png` | Service Sysmon64 actif + Observateur d'événements Sysmon |
| 5 | `axe1_auditd_regles_<date>.png` | `auditctl -l` et `ausearch -k identity` |
| 6 | `axe1_agents_actifs_<date>.png` | Dashboard → *Agents* : 3 agents actifs, groupes |
| 7 | `axe1_agent_windows_<date>.png` | `ossec.log` : « Connected to the server » |
| 8 | `axe1_preuve_windows_<date>.png` | Discover : événements 4625 / 4720 / Sysmon |
| 9 | `axe1_preuve_dvwa-web_<date>.png` | Discover : `data.audit.key` + logs Apache |
| 10 | `axe1_logtest_<date>.png` | `wazuh-logtest` : phases 1-2-3 sur une ligne Apache |
| 11 | `axe1_ecs_<date>.png` | Sortie de `wazuh_to_ecs.py --pretty` |
| 12 | `axe1_verification_collecte_<date>.png` | Sortie de `verify_logs.sh` (volumes par source) |
| 13 | `axe1_bruit_avant_apres_<date>.png` | Volume d'événements avant / après filtrage (semaine 3) |

## 4. Mesure de la réduction du bruit (semaine 3)

Pour la capture 13 et le chapitre 1 :
1. Pendant 1 h, collecter **sans filtre** (snapshot de la VM, config Sysmon `swift` ou aucune requête XPath).
2. Noter le nombre d'événements par heure (`verify_logs.sh`, section 4).
3. Restaurer la configuration du mini-SOC, mesurer de nouveau sur 1 h d'activité comparable.
4. Reporter le tableau dans le rapport :

| Source | Événements/heure sans filtre | Avec filtre | Réduction |
|--------|------------------------------|-------------|-----------|
| Security | … | … | … % |
| Sysmon | … | … | … % |
| Auditd | … | … | … % |
