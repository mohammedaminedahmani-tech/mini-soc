# Politique de journalisation du mini-SOC (Axe 1 – M1)

| Version | Date | Auteur | Relecteur |
|---------|------|--------|-----------|
| 1.0 | 2026-12 | M1 | M4 (relecture croisée) |

## 1. Objectif et périmètre

Cette politique définit **quels événements sont collectés, sur quelles machines,
pourquoi, et ce qui est volontairement exclu**. Elle vise trois objectifs :

1. **Détecter** les techniques MITRE ATT&CK couvertes par les règles de corrélation (Axe 2)
   et par la CTI (Axe 3) ;
2. **Enquêter** : disposer des preuves nécessaires aux playbooks et à la forensique (Axe 4) ;
3. **Maîtriser le volume** : la VM SIEM n'a que 4 Go de RAM ; chaque événement inutile
   consomme du CPU, du disque et du temps d'analyste.

Périmètre : `win-cible`, `dvwa-web`, `kali-att` (le serveur `soc-wazuh` journalise
nativement sa propre activité).

## 2. Principes

| Principe | Application |
|----------|-------------|
| **Filtrer au plus près de la source** | Configuration Sysmon, requêtes XPath de l'agent, règles Auditd. Ce qui n'est pas utile ne quitte pas la machine. |
| **Liste blanche pour les journaux bavards** | Journal Sécurité Windows : seuls 23 Event ID sont collectés. |
| **Liste noire pour la création de processus** | Tout processus est journalisé sauf le bruit connu : un attaquant ne doit pas pouvoir passer « entre les mailles ». |
| **Chaque événement retenu est justifié** | Lien vers une technique MITRE, une règle, ou un besoin d'enquête. |
| **Redondance sur les points critiques** | 4688 (natif) en plus de Sysmon 1 : si l'attaquant arrête Sysmon (T1562.001), la création de processus reste visible. |
| **Protection des journaux** | Effacement de journaux (1102, 104, clé Auditd `audit_log_tamper`) et modification de l'audit (4719) sont eux-mêmes journalisés. |
| **Horodatage fiable** | NTP sur toutes les VM, horodatage UTC dans l'indexer. |

## 3. Événements retenus

### 3.1 Windows – Sysmon (`configs/sysmon/sysmonconfig-minisoc.xml`)

| Event | Type | Mode | Ce qui est retenu | Justification / MITRE |
|-------|------|------|-------------------|-----------------------|
| 1 | Création de processus | exclusion | Tout sauf maintenance Windows, Defender, agent Wazuh, outils VM | T1059, T1021.002 (PsExec), T1136 (`net user /add`), T1053 (`schtasks`), T1548 |
| 2 | Modification d'horodatage | inclusion | Dossiers utilisateurs et Temp | T1070.006 (timestomping) |
| 3 | Connexion réseau | inclusion | LOLBins (powershell, rundll32, certutil...), binaires dans dossiers inscriptibles, ports 22/135/445/3389/4444/5985 | T1021 (mouvement latéral), C2, T1105 |
| 6 | Chargement de pilote | exclusion | Pilotes non signés Microsoft/VM | Rootkits (T1014) |
| 8 | CreateRemoteThread | exclusion | Tout sauf processus système légitimes | Injection T1055 |
| 10 | Accès processus | inclusion | Accès à `lsass.exe` avec droits de lecture mémoire | Vol d'identifiants T1003.001 |
| 11 | Création de fichier | inclusion | Startup, Tasks, `PSEXESVC.exe`, exécutables/scripts, notes de rançon | T1547.001, T1053.005, T1021.002, T1486 (playbook rançongiciel) |
| 12/13/14 | Registre | inclusion | Clés Run, services, contournement UAC, Defender, IFEO, WDigest, RDP | T1547.001, T1543.003, T1548.002, T1562.001 |
| 15 | Flux alternatif | inclusion | Téléchargements | Origine des fichiers (Mark-of-the-Web) |
| 17/18 | Canaux nommés | inclusion | `PSEXESVC`, `RemCom`, `paexec`, canaux Cobalt Strike | T1021.002 |
| 19/20/21 | WMI | tout | Abonnements WMI | Persistance T1546.003 (très rare donc peu volumineux) |
| 22 | Requête DNS | exclusion | Tout sauf domaines Microsoft / infrastructure du lab | **Exfiltration DNS T1048**, C2, matching des domaines CTI (Axe 3) |
| 25 | Altération de processus | tout | Process hollowing | T1055.012 |
| 26 | Suppression de fichier | inclusion | Fichiers utilisateurs, `.evtx` | Rançongiciel T1485/T1486, effacement de traces |

Les hachages **MD5, SHA256 et IMPHASH** sont calculés pour permettre le matching
avec VirusTotal / OTX (Axe 3).

### 3.2 Windows – journaux natifs (`configs/wazuh/shared/windows/agent.conf`)

| Canal | Event ID | Signification | Justification / MITRE |
|-------|----------|---------------|-----------------------|
| Security | 4624 / 4625 | Ouverture de session réussie / échouée | **T1110 brute force** puis succès (règle de corrélation M2), T1078 |
| Security | 4647, 4648 | Fermeture de session, connexion avec identifiants explicites | Durée de session, `runas` / mouvement latéral |
| Security | 4672 | Privilèges spéciaux attribués | Connexion administrateur, T1078.003 |
| Security | 4688 | Création de processus (avec ligne de commande) | Redondance de Sysmon 1 |
| Security | 4697 | Service installé | PsExec (T1021.002), persistance T1543.003 |
| Security | 4698 / 4702 | Tâche planifiée créée / modifiée | **T1053.005** |
| Security | 4720, 4722, 4724, 4726, 4738 | Création, activation, réinitialisation, suppression, modification de compte | **T1136.001**, T1098 |
| Security | 4728, 4732, 4756 | Ajout à un groupe (Administrateurs...) | T1098, élévation de privilèges |
| Security | 4740, 4776 | Verrouillage de compte, validation NTLM | Brute force T1110 |
| Security | 4719, 1102 | Politique d'audit modifiée, journal effacé | T1562.002, T1070.001 |
| Security | 5140, 5145 | Accès aux partages `ADMIN$`, `IPC$` | **PsExec T1021.002** |
| System | 7045, 7040, 104 | Nouveau service, type de démarrage modifié, journal effacé | T1543.003, T1021.002, T1070.001 |
| PowerShell/Operational | 4104 | Script Block Logging | T1059.001, déobfuscation automatique |
| Defender/Operational | 1116, 1117, 5001, 5007 | Détection / action, protection désactivée, config modifiée | T1562.001, contexte pour les playbooks |

### 3.3 Linux – Auditd (`configs/auditd/minisoc.rules`)

| Clé (`data.audit.key`) | Ce qui est surveillé | Justification / MITRE |
|------------------------|----------------------|-----------------------|
| `identity`, `user_mgmt` | `/etc/passwd`, `shadow`, `group`, outils `useradd`, `usermod`, `passwd` | **T1136**, T1098 |
| `priv_esc`, `perm_mod` | `sudo`, `su`, `/etc/sudoers`, `chmod`/`chown` par un utilisateur | **T1548.003**, T1548.001 |
| `cron`, `systemd_persist`, `ssh_keys`, `ld_preload` | Crontab, unités systemd, `authorized_keys`, `ld.so.preload` | **T1053.003**, T1543.002, T1098.004, T1574.006 |
| `exec_user`, `exec_root` | `execve` des utilisateurs réels (auid ≥ 1000) | T1059.004 |
| `web_exec`, `web_net_connect` | Commandes et connexions lancées par `www-data` (uid 33) | **Web shell / injection de commande DVWA** (T1505.003, T1190) |
| `susp_tool`, `susp_dns`, `net_connect` | `curl`, `wget`, `nc`, `nmap`, `base64`, `dig`, `nslookup`, `connect()` sortants | T1105, **T1048 exfiltration** |
| `kernel_modules` | Chargement de modules noyau | Rootkits T1547.006 |
| `audit_config`, `audit_tools`, `audit_log_tamper`, `log_delete` | Modification d'Auditd, suppression dans `/var/log` | T1562.012, T1070.002 |

### 3.4 Linux – applicatif (`configs/wazuh/shared/dvwa/agent.conf`, `linux/agent.conf`)

| Source | Justification |
|--------|---------------|
| Apache `access.log` (DVWA) | Brute force du formulaire de login, injections SQL / commande / XSS, scans (nikto, sqlmap) – T1190, T1110 |
| Apache `error.log` | Erreurs PHP provoquées par des injections |
| `/var/log/auth.log` | SSH, sudo – T1110, T1078 |
| FIM (syscheck) | `/etc/passwd`, `/etc/sudoers`, `/etc/cron.d`, `/root/.ssh`, arborescence DVWA (dépôt de web shell), dossiers Startup/Tasks et clés Run sous Windows |

## 4. Bruit exclu et justification

| Bruit exclu | Où | Pourquoi c'est sans risque |
|-------------|----|-----------------------------|
| Processus de maintenance Windows (SearchIndexer, backgroundTaskHost, wermgr, TiWorker, Windows Update) | Sysmon 1 | Chemins exacts dans `System32` : un malware nommé pareil mais ailleurs reste visible |
| Defender, outils VMware/VirtualBox, agent Wazuh, Sysmon | Sysmon 1/3/11/12 | Outils de sécurité ou d'infrastructure du lab ; leur arrêt reste détecté (Defender 5001, Wazuh « agent disconnected ») |
| `svchost.exe -k` lancé par `services.exe` | Sysmon 1 | Parenté légitime ; un `svchost` lancé par autre chose reste journalisé |
| Chargement d'images (Sysmon 7) et fin de processus (Sysmon 5) | Sysmon | Plusieurs milliers d'événements/heure ; non requis par nos règles |
| DNS vers Microsoft, Windows Update, Bing, Tailscale | Sysmon 22 | Domaines légitimes à très fort volume ; l'exfiltration de l'exercice utilise un domaine contrôlé par l'attaquant |
| Tous les Event ID Sécurité hors liste blanche (5156 filtrage WFP, 4663 accès objet, 4658/4656 handles, 4634 logoff...) | Requête XPath | Volume énorme ; 4634 redondant avec 4647 |
| 4624 de type 5 (services), comptes machine `NOM$`, comptes SYSTEM/SERVICE LOCAL/RÉSEAU, DWM/UMFD | Règles `rules/m1_filtrage_bruit.xml` (ID 100900-100902) | Authentifications internes de Windows, jamais interactives |
| Messages Auditd `CWD`, `EOE` | `minisoc.rules` | Pas d'information exploitable (le chemin est déjà dans `PATH`) |
| Lectures de `/var/ossec` par l'agent Wazuh, `execve` des démons système (auid non défini) | `minisoc.rules` | L'agent lit ses fichiers en continu ; les démons ne sont pas des utilisateurs (sauf `www-data`, explicitement suivi) |

## 5. Conservation et protection

| Élément | Valeur | Justification |
|---------|--------|---------------|
| Journal Sécurité Windows | 256 Mo | Tampon si l'agent est déconnecté |
| Journal Sysmon | 128 Mo | Idem |
| Auditd | `max_log_file = 50` Mo, format `ENRICHED` | Noms d'utilisateurs résolus à la source |
| Indexer Wazuh | 30 jours (politique ISM, à définir avec M2) | Durée du projet + démo |
| Intégrité | Effacement de journaux et changement d'audit journalisés ; option `-e 2` (Auditd immuable) pour la démo | T1070, T1562 |

## 6. Matrice de couverture (sources ↔ règles de M2)

| Technique (règle M2) | Sources Axe 1 qui l'alimentent |
|----------------------|--------------------------------|
| T1110 brute force puis succès | Security 4625 → 4624, 4776, 4740 ; Apache access.log (login DVWA) ; auth.log |
| T1021.002 PsExec | Sysmon 1 (`PSEXESVC.exe`), 11, 17/18 (pipe), 3 (port 445) ; Security 5140/5145, 4697 ; System 7045 |
| T1548 élévation | Sysmon 1 (IntegrityLevel), 12/13 (clés UAC) ; Security 4672, 4732 ; Auditd `priv_esc` |
| T1048 exfiltration DNS | Sysmon 22 (longueur / entropie du sous-domaine) ; Auditd `susp_dns` |
| T1136 / T1053 création de compte, persistance | Security 4720, 4732, 4698 ; Sysmon 1, 11 (Tasks) ; Auditd `identity`, `user_mgmt`, `cron` ; FIM |

## 7. Révision

La politique est revue en semaine 3 (« affiner la journalisation, réduire le bruit ») à partir
du tableau de bord : les 10 sources d'événements les plus volumineuses sont examinées, et
toute nouvelle exclusion est ajoutée à la section 4 avec sa justification.
