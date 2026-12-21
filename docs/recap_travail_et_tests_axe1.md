# Axe 1 (M1) : récapitulatif du travail réalisé et des tests

**Projet :** Mini-SOC (équipe de 4)
**Membre :** M1, Infrastructure et Log Management
**Date :** 16/12/2026, mis à jour le 21/12/2026 (déploiement Windows réel)
**Dépôt :** `mini-soc` (dernier commit de l'Axe 1 : `489b8bd`)

Ce document résume tout ce qui a été produit pour l'Axe 1, comment cela a été testé, et ce qu'il faut savoir avant de passer la main à M2 (détection et corrélation). Les captures des tests sont dans `docs/captures/tests/`, et une version PDF avec descriptions accompagne ce fichier (`docs/recap_travail_et_tests_axe1.pdf`).

---

## 1. Ce qui a été réalisé

### 1.1 Architecture et réseau

| Élément | Fichier |
|---|---|
| Schéma d'architecture (VM, réseau, flux de logs) | `docs/architecture.svg`, `docs/architecture.md` |
| Plan d'adressage, création des VM, ports à ouvrir | `docs/installation_reseau_vm.md` |
| Ordre d'exécution de tous les scripts | `docs/README_axe1.md` |

Les VM prévues sont la cible Windows 10 (`WIN-CIBLE`), le serveur web vulnérable (`dvwa-web`, Ubuntu + DVWA en Docker), le serveur Wazuh (`soc-wazuh`, géré par M2) et l'attaquant Kali.

### 1.2 Collecte côté Windows

| Élément | Fichier | Rôle |
|---|---|---|
| Stratégie d'audit avancée | `scripts/windows/01_audit_policy.ps1` | Active l'audit des connexions, des comptes, des processus (avec ligne de commande) et du PowerShell (4104) |
| Sysmon | `configs/sysmon/sysmonconfig-minisoc.xml`, `scripts/windows/02_install_sysmon.ps1` | Config basée sur SwiftOnSecurity et Olaf Hartong : processus, réseau, DNS, registre, fichiers, injection |
| Agent Wazuh | `scripts/windows/03_install_wazuh_agent.ps1` | Installe l'agent, l'enrôle dans le groupe `windows` |
| Événements de test | `scripts/windows/99_generate_test_events.ps1` | Génère des événements connus (échecs de connexion, création de compte, PowerShell, DNS...) |

### 1.3 Collecte côté Linux

| Élément | Fichier | Rôle |
|---|---|---|
| Règles Auditd | `configs/auditd/minisoc.rules` | Comptes et mots de passe, sudo, cron, SSH, modules noyau, outils réseau, exécution depuis le serveur web... (clés `-k`) |
| Installation Auditd | `scripts/linux/01_install_auditd.sh` | Installe auditd, charge les règles, vérifie avec `ausearch` |
| Agent Wazuh | `scripts/linux/02_install_wazuh_agent.sh` | Installe et enrôle l'agent (groupes `linux,dvwa`), exclut l'agent lui-même de l'audit |
| DVWA | `configs/dvwa/docker-compose.yml`, `scripts/linux/03_deploy_dvwa.sh` | Déploie DVWA, les logs Apache sont écrits sur l'hôte pour être lus par l'agent |
| Événements de test | `scripts/linux/99_generate_test_events.sh` | Compte créé/supprimé, lecture de `/etc/shadow`, cron, outils réseau, échecs sudo, attaques web |

### 1.4 Configuration centralisée sur le manager Wazuh

| Élément | Fichier | Rôle |
|---|---|---|
| Groupes d'agents | `scripts/manager/setup_agent_groups.sh` | Crée les groupes `windows`, `linux`, `dvwa`, déploie leur `agent.conf` et les règles anti-bruit |
| Config par groupe | `configs/wazuh/shared/{windows,linux,dvwa}/agent.conf` | Quels journaux chaque type de machine envoie (liste blanche des Event ID Windows, Sysmon, Defender, Auditd, Apache, FIM) |
| Archivage complet | `scripts/manager/enable_archives.sh` | Garde tous les événements (`archives.json`), pas seulement les alertes |

### 1.5 Politique de journalisation et réduction du bruit

- `docs/politique_journalisation.md` : quoi collecter, pourquoi, avec quelle durée de conservation.
- `rules/m1_filtrage_bruit.xml` : 3 règles Wazuh (100900, 100901, 100902) qui suppriment les connexions Windows sans intérêt :
  - connexions de service (type 5) ;
  - comptes machine (`NOM$`) ;
  - comptes système (SYSTEM, LOCAL SERVICE, NETWORK SERVICE, DWM, UMFD).

### 1.6 Normalisation (ECS)

- `docs/normalisation.md` : correspondance entre les champs Wazuh et le format ECS (Elastic Common Schema).
- `scripts/normalisation/wazuh_to_ecs.py` : convertit les alertes ou archives Wazuh en JSON ECS (`event`, `host`, `user`, `source`, `process`, `url`, `dns`, `threat`...).

### 1.7 Preuves et vérification

- `scripts/verify/verify_logs.sh` : liste les agents, leurs groupes, le dernier événement reçu par source, et le volume indexé.
- `docs/preuves_et_captures.md` : liste des captures attendues pour le rapport.

### 1.8 Rapport et présentation

- `rapport/M1_introduction.md` : introduction du rapport.
- `rapport/M1_chapitre1_architecture_log_management.md` : chapitre 1.
- `ppt/M1_slides_1-5.md` : contenu des slides 1 à 5.

---

## 2. Comment les tests ont été faits

Les premiers tests (16/12) ont été faits sur un environnement de test, pas sur le lab final. Le déploiement réel de Windows est décrit en section 4.

| Machine de test | Rôle | Système |
|---|---|---|
| `soc-test` (192.168.27.129) | Joue le rôle du serveur de M2 : **Wazuh manager 4.14.11** seul (sans indexer ni dashboard) | Ubuntu 24.04, VMware |
| `dvwa-web` (192.168.27.128) | Serveur web cible : Auditd + DVWA + agent Wazuh | Ubuntu 24.04, VMware |

Pour Windows, faute d'espace disque pour une VM Windows à ce moment-là, des **événements Windows au format exact de l'agent** (XML EventChannel) ont été envoyés directement au moteur d'analyse du manager. C'est le même chemin que celui d'un vrai agent après réception.

Les scripts du dépôt ont été lancés **tels quels**, sans modification à la main pendant le test.

---

## 3. Résultats des tests

### 3.1 Vérifications sans machine

| Test | Outil | Résultat |
|---|---|---|
| Config Sysmon contre le schéma officiel (Sysmon v15.31) | validation XML | ✅ 150 filtres, aucune erreur |
| Scripts bash | ShellCheck | ✅ 1 avertissement trouvé et corrigé (`setup_agent_groups.sh`) |
| Appels système des règles Auditd | `ausyscall` | ✅ 17/17 reconnus |
| Syntaxe XML, bash, PowerShell, Python | parseurs | ✅ |
| Normalisation ECS sur l'échantillon | `wazuh_to_ecs.py` | ✅ |

### 3.2 Tests sur les VM

| # | Test | Résultat | Capture |
|---|---|---|---|
| 1 | Installation du manager Wazuh 4.14.11 | ✅ 10 services actifs | `01_manager_wazuh.png` |
| 2 | `setup_agent_groups.sh` : 3 groupes, `verify-agent-conf: OK` ×3, règles anti-bruit installées | ✅ | `02_groupes_agent_conf.png` |
| 3 | `01_install_auditd.sh` : 57 règles chargées, événement `key=identity` retrouvé | ✅ après correction | `03_auditd.png` |
| 4 | `03_deploy_dvwa.sh` : DVWA répond (HTTP 200), logs Apache sur l'hôte avec la vraie IP du client | ✅ | `04_dvwa.png` |
| 5 | Décodage par Wazuh d'une attaque SQLi Apache (règle 31106) et d'un événement Auditd | ✅ | `05_logtest_apache_auditd.png` |
| 6 | `02_install_wazuh_agent.sh` : enrôlement, connexion, groupes `linux, dvwa` | ✅ après correction | `06_agent_linux.png` |
| 7 | L'agent reçoit sa config de groupe et surveille Apache, Auditd, auth.log, FIM | ✅ | `07_config_recue.png` |
| 8 | `99_generate_test_events.sh` puis réception dans Wazuh : 25 clés Auditd différentes, Apache, sudo, PAM | ✅ | `08_evenements_recus.png` |
| 9 | Alertes générées pour `dvwa-web` (création de compte, groupe, connexion...) | ✅ | `09_alertes_dvwa.png` |
| 10 | `verify_logs.sh` : agents, groupes, dernier événement par source | ✅ après correction | `10_verify_logs.png` |
| 11 | Règles anti-bruit Windows : **sans** elles le bruit alerte, **avec** elles il disparaît, un vrai utilisateur alerte toujours | ✅ | `11_regles_anti_bruit.png` |
| 12 | Événements Windows et Sysmon : décodage `windows_eventchannel`, 4625 et 4720 alertent, champs Sysmon extraits | ✅ | `12_evenements_windows.png` |
| 13 | `wazuh_to_ecs.py` sur 3 349 vrais événements | ✅ 0 erreur | `13_normalisation_ecs.png` |

### 3.3 Bugs trouvés pendant les tests et corrigés

| # | Problème | Correction |
|---|---|---|
| 1 | `setup_agent_groups.sh` : avertissement ShellCheck (résultat de `grep -q` non fiable avec `pipefail`) | Utilisation de `<<<` au lieu d'un pipe |
| 2 | `ausearch` restait bloqué quand le script tourne sans terminal | Ajout de `--input-logs` (2 scripts) |
| 3 | Auditd refusait la règle sur `/var/ossec` (dossier absent avant l'installation de l'agent) | Règle retirée de `minisoc.rules` ; l'exclusion de l'agent est ajoutée par `02_install_wazuh_agent.sh` |
| 4 | Le script de l'agent se terminait en erreur alors que l'agent fonctionnait | Le script attend la connexion et affiche « OK : agent connecté » |
| 5 | `verify_logs.sh` affichait une erreur Python si l'indexer n'est pas joignable | Message clair à la place, et délai maximum de 15 s |

Toutes ces corrections sont dans le commit `489b8bd` (sauf la n°1, commit `4338457`).

---

## 4. Déploiement réel de Windows (21/12/2026)

La VM `win-cible` (Windows 10 Pro 22H2, build 19045) a été installée sur le PC de M1, puis reliée au vrai serveur Wazuh de M2 (`socwazuh`, 100.87.28.106) par Tailscale.

| # | Test | Résultat | Capture (`docs/captures/windows/`) |
|---|---|---|---|
| 1 | `01_audit_policy.ps1` : 13 sous-catégories d'audit, sur un Windows en français | ✅ | `02_audit_policy.png` |
| 2 | `02_install_sysmon.ps1` : signature Microsoft valide, configuration acceptée, service actif | ✅ après correction | `03_sysmon.png` |
| 3 | `03_install_wazuh_agent.ps1` : ports 1514/1515 joignables, agent 4.14.11 signé, enrôlé dans le groupe `windows` | ✅ après correction | `04_agent_installe.png` |
| 4 | Agent `connected`, `agent.conf` du groupe reçu : Security, System, Sysmon, PowerShell, Defender | ✅ | `05_agent_connecte.png` |
| 5 | `99_generate_test_events.ps1`, agent connecté (marqueur `145957`) | ✅ script terminé, messages envoyés et acquittés par le manager | `06_evenements_test.png` |
| 6 | Dashboard de M2 : `WIN-CIBLE` active, groupe `windows`, version 4.14.11 | ✅ | `07_dashboard_agents.png` |
| 7 | Dashboard de M2 : 9 alertes pour les Event ID 4625, 4720, 4732 et 4698 | ✅ | `08_dashboard_alertes.png` |

Détail des 9 alertes reçues par le serveur de M2 :

| Event ID | Règle | Description | Nombre |
|---|---|---|---|
| 4625 | 60122 (Wazuh) | Échec de connexion | 4 |
| 4625 | 100100 (M2) | Brute force depuis ::1 | 1 |
| 4720 | 100140 (M2) | Création d'un compte Windows | 1 |
| 4732 | 100120 (M2) | Compte ajouté au groupe Administrateurs | 1 |
| 4698 | 100141 (M2) | Tâche planifiée créée | 2 |

Quatre règles de corrélation de M2 sont donc validées avec une vraie machine Windows. Une des deux alertes 100141 vient d'une tâche créée par Windows lui-même (compte SYSTEM) : c'est un faux positif à traiter par M2.

La VM a ensuite rejoint le réseau Tailscale de M2 (nouvelle adresse : 100.70.159.31). L'agent s'est reconnecté sans réinstallation.

Événements comptés dans les journaux Windows lors d'un premier passage du script, avant l'installation de l'agent : 4625 ×5, 4720, 4732, 4726 et 4698 ×1 chacun, 4104, et Sysmon 1, 3, 11, 13 et 22.

Bugs trouvés sur ce vrai Windows et corrigés :

| # | Problème | Correction |
|---|---|---|
| 6 | Téléchargements très lents dans PowerShell 5.1 (barre de progression) | `$ProgressPreference = 'SilentlyContinue'` (scripts 02 et 03) |
| 7 | Sysmon enregistrait ses propres résolutions DNS inverses (`.arpa`), risque de faux positifs pour la règle d'exfiltration DNS | `DnsLookup` désactivé et `.arpa` exclu dans la config Sysmon |
| 8 | Journal `System` collecté deux fois (config locale + groupe) | Le script 03 retire aussi le bloc `System` par défaut |
| 9 | Le script 03 se terminait avant la connexion de l'agent | Il attend la connexion et affiche « OK : agent connecté » |

### Ce qui reste à vérifier

- **Sysmon et PowerShell (4104) dans le dashboard** : ils sont collectés par l'agent, mais leur arrivée côté serveur n'a pas encore été vérifiée.
- **Agents `dvwa-web` (M4) et Kali (M3)** : pas encore connectés au serveur de M2.
- **Section 4 de `verify_logs.sh`** (volume dans l'indexer) : à lancer sur le serveur de M2.
- **Script 03 corrigé** : les corrections 8 et 9 ont été testées séparément sur la VM, pas par une réinstallation complète de l'agent.

---

## 5. Points importants pour M2

1. **Connexions Windows réussies :** dans Wazuh 4.14, une connexion réussie depuis le réseau est classée par la règle officielle **92651** au niveau 0 (pas d'alerte). C'est normal. Une règle « brute force puis succès » doit partir de `if_sid 92651` ou `60106`.
2. **Disque du serveur Wazuh :** le scanner de vulnérabilités télécharge plus de 10 Go. Prévoir **au moins 50 Go** pour `soc-wazuh`.
3. **Démarrage lent du manager :** sur une VM lente, le premier démarrage peut dépasser le délai de systemd. Solution : `TimeoutStartSec=600` (voir `docs/README_axe1.md`).
4. **Agent réinstallé :** le manager refuse un nom déjà connu (`Duplicate agent name`). Il faut supprimer l'ancien agent avec `manage_agents -r <ID>` (détails dans `docs/README_axe1.md`).
5. **Version de Wazuh :** la version testée est 4.14.11. L'agent installé sur `WIN-CIBLE` est aussi en 4.14.11 (paramètre `-Version` du script 03) (un agent peut être plus ancien que le manager, pas l'inverse).
