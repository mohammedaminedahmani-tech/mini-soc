# Chapitre 1 – Architecture et Log Management

> Rédacteur : M1 · Relecteur : M4
> Les passages entre crochets `[…]` sont à compléter avec les valeurs réelles mesurées
> (IP, versions, volumes) et les captures d'écran.

## 1.1 Objectif de l'axe

Un SOC ne peut détecter que ce qu'il voit. L'objectif de l'axe 1 est de fournir au SIEM une
**visibilité suffisante, fiable et maîtrisée** sur les systèmes du laboratoire :

- **suffisante** : chaque technique MITRE ATT&CK visée par les règles de corrélation (axe 2)
  et par le scénario d'attaque (axe 3) doit laisser une trace exploitable ;
- **fiable** : les événements doivent arriver complets, horodatés de façon cohérente et
  structurés en champs identiques d'une source à l'autre ;
- **maîtrisée** : le volume doit rester compatible avec une VM SIEM de 4 Go de RAM et avec le
  temps d'un analyste, ce qui impose de filtrer le bruit dès la source.

Les livrables de l'axe sont : le schéma d'architecture, la politique de journalisation et la
preuve que les journaux remontent dans le SIEM.

## 1.2 Choix techniques et justification

### 1.2.1 Architecture distribuée sur les postes de l'équipe

Chaque membre dispose d'un PC de 8 Go de RAM, ce qui ne permet pas d'héberger toutes les VM
sur une seule machine. Les VM ont donc été réparties (tableau 1.1) et reliées par un réseau
commun.

*Tableau 1.1 – Répartition des machines virtuelles*

| VM | Hôte | OS | RAM | Rôle |
|----|------|----|-----|------|
| soc-wazuh | PC M2 | Ubuntu Server | 4 Go | SIEM Wazuh tout-en-un |
| win-cible | PC M1 | Windows 10 Pro 22H2 | 2,5 Go | Poste cible |
| dvwa-web | PC M4 | Ubuntu Server + Docker | 1 Go | Serveur web vulnérable DVWA |
| kali-att | PC M3 | Kali Linux sans interface | 1,5 Go | Attaquant et scripts CTI |

Pour le réseau, deux options ont été prévues : un **réseau en pont** sur le même Wi-Fi (le
plus simple, mais parfois bloqué par l'isolation des clients sur les réseaux publics) et un
réseau overlay **Tailscale** (WireGuard), qui fonctionne même lorsque les membres sont sur
des réseaux différents. C'est **Tailscale** qui a été retenu. Les adresses sont fixées (réservation
DHCP ou IP statique) car les agents doivent toujours joindre le manager.

*Figure 1.1 – Architecture du mini-SOC* (`docs/architecture.svg`)

Les seuls flux nécessaires à la collecte sont les ports **1514/TCP** (événements, chiffrés
en AES par Wazuh) et **1515/TCP** (enrôlement) des agents vers le manager, ainsi que
**443/TCP** pour l'accès au dashboard.

### 1.2.2 Wazuh comme plateforme de collecte

Wazuh a été retenu (en accord avec l'axe 2) car il fournit dans une seule solution open
source : des agents multi-plateformes, des décodeurs natifs pour les journaux Windows,
Auditd et Apache, un moteur de règles avec mapping MITRE, la surveillance d'intégrité (FIM)
et la réponse active utilisée par l'axe 4. L'alternative « Elastic Stack + Beats » demande
davantage de mémoire et de composants à assembler ; Graylog n'offre pas de moteur de
corrélation MITRE natif.

Un point important de l'architecture est la **configuration centralisée** : les agents sont
rangés dans des groupes (`windows`, `linux`, `dvwa`) et reçoivent leur configuration de
collecte depuis le manager (`/var/ossec/etc/shared/<groupe>/agent.conf`). Toute évolution de
la politique de journalisation est ainsi déployée sans intervenir sur les postes.

### 1.2.3 Sysmon pour la visibilité Windows

Les journaux Windows natifs ne donnent ni le hachage des exécutables, ni les connexions
réseau par processus, ni les requêtes DNS. **Sysmon** (Sysinternals, Microsoft) comble ces
manques. Deux configurations de référence existent :

- **SwiftOnSecurity** : très commentée, orientée « signal élevé, bruit faible » ;
- **Olaf Hartong (sysmon-modular)** : modulaire, chaque règle taguée avec une technique MITRE,
  mais plus volumineuse.

Nous avons construit une configuration dérivée (`configs/sysmon/sysmonconfig-minisoc.xml`)
qui reprend la philosophie de SwiftOnSecurity — création de processus en mode *exclusion*,
autres types en mode *inclusion* — et l'étiquetage MITRE de sysmon-modular, en la réduisant
aux techniques du projet. Les événements de chargement d'image (ID 7), très volumineux, ont
été désactivés pour respecter la contrainte de 2 Go de RAM. La configuration SwiftOnSecurity
d'origine reste installable par le script (`-Profile swift`) à titre de comparaison.

### 1.2.4 Auditd pour la visibilité Linux

Sur Linux, **Auditd** journalise au niveau du noyau les appels système (exécutions, accès
aux fichiers sensibles, connexions). Les règles (`configs/auditd/minisoc.rules`) s'inspirent
du jeu de règles de référence de Florian Roth (Neo23x0) et des recommandations ANSSI / CIS.
Chaque règle porte une **clé** (`-k identity`, `-k web_exec`…) qui devient le champ
`data.audit.key` dans Wazuh et simplifie l'écriture des règles de corrélation.

Le choix le plus spécifique au projet concerne le serveur DVWA : les commandes lancées par
l'utilisateur du serveur web (`www-data`, uid 33) sont toutes journalisées (`web_exec`), ce
qui permet de détecter une injection de commande ou un web shell même lorsque l'attaquant
n'a pas de session interactive.

### 1.2.5 Normalisation : JSON Wazuh puis ECS

Wazuh décode chaque événement en **JSON structuré** avant indexation. Pour permettre des
requêtes transverses et faciliter le matching CTI, un script
(`scripts/normalisation/wazuh_to_ecs.py`) aligne en plus ces documents sur l'**Elastic
Common Schema (ECS)** : une adresse IP source s'appelle `source.ip` qu'elle vienne du journal
Sécurité, de Sysmon, d'Auditd ou d'Apache.

## 1.3 Mise en œuvre

### 1.3.1 Réseau et machines virtuelles

Les VM ont été créées selon `docs/installation_reseau_vm.md` : installation des OS, mises à
jour, **synchronisation NTP** (indispensable pour la corrélation temporelle et la chronologie
forensique), pare-feu (ouverture de 1514/1515/443 sur le manager, partage de fichiers sur la
cible Windows pour les tests de mouvement latéral). DVWA est déployé en conteneur Docker
(`scripts/linux/03_deploy_dvwa.sh`) avec les journaux Apache montés sur l'hôte
(`/opt/dvwa/logs/apache2`) pour être lus par l'agent. Un snapshot de chaque VM est pris avant
chaque grande étape.

*Figure 1.2 – Test de connectivité entre les VM* (`axe1_reseau_ping_[date].png`)

### 1.3.2 Durcissement de la journalisation Windows

Le script `scripts/windows/01_audit_policy.ps1` :

1. active 13 sous-catégories de la **stratégie d'audit avancée** (validation des identifiants,
   ouverture de session, gestion des comptes et des groupes, création de processus, tâches
   planifiées, partages réseau détaillés…), en utilisant leurs GUID pour fonctionner sur un
   Windows en français comme en anglais ;
2. ajoute la **ligne de commande** à l'événement 4688 ;
3. active le **Script Block Logging** PowerShell (événement 4104), qui enregistre le code
   réellement exécuté, y compris après désobfuscation ;
4. augmente la taille des journaux (Security 256 Mo) pour ne rien perdre si l'agent est
   temporairement déconnecté.

*Figure 1.3 – Stratégie d'audit appliquée* (`axe1_auditpol_[date].png`)

### 1.3.3 Installation de Sysmon

Le script `scripts/windows/02_install_sysmon.ps1` télécharge Sysmon depuis Sysinternals,
**vérifie la signature Authenticode Microsoft** avant exécution, puis installe la
configuration du mini-SOC (`Sysmon64.exe -accepteula -i`). Les hachages MD5, SHA256 et
IMPHASH sont calculés pour chaque processus afin d'être comparés aux IoC (axe 3).

*Figure 1.4 – Service Sysmon actif et premiers événements* (`axe1_sysmon_install_[date].png`)

### 1.3.4 Installation d'Auditd

Sur `dvwa-web` et `kali-att`, `scripts/linux/01_install_auditd.sh` installe Auditd, passe le
format de journal en `ENRICHED` (noms d'utilisateurs résolus à la source), sauvegarde les
règles par défaut et charge `minisoc.rules` via `augenrules`. Un test immédiat
(`touch /etc/passwd` puis `ausearch -k identity`) valide le chargement.

*Figure 1.5 – Règles Auditd chargées* (`axe1_auditd_regles_[date].png`)

### 1.3.5 Déploiement des agents Wazuh

L'ordre de déploiement est important :

1. **sur le manager**, `scripts/manager/setup_agent_groups.sh` crée les groupes, y dépose les
   fichiers `agent.conf` (vérifiés par `verify-agent-conf`) et installe les règles de
   filtrage du bruit ;
2. **sur Windows**, `scripts/windows/03_install_wazuh_agent.ps1 -Manager <IP>` teste les ports,
   télécharge le MSI officiel, vérifie sa signature, l'installe avec enrôlement automatique
   dans le groupe `windows`, puis retire de la configuration locale les blocs « Security » et
   « System » par défaut (qui collectent presque tout) au profit des requêtes filtrées du groupe ;
3. **sur Linux**, `scripts/linux/02_install_wazuh_agent.sh <IP> linux,dvwa` ajoute le dépôt
   APT signé de Wazuh, installe l'agent, l'enrôle et bloque sa version (`apt-mark hold`) pour
   qu'il ne devienne jamais plus récent que le manager.

*Figure 1.6 – Les trois agents actifs dans le dashboard* (`axe1_agents_actifs_[date].png`)

### 1.3.6 Politique de journalisation

La politique complète est donnée dans `docs/politique_journalisation.md` (annexe A1). Elle
repose sur sept principes, dont les plus structurants sont :

- **filtrer au plus près de la source** (configuration Sysmon, requêtes XPath des agents,
  règles Auditd), pour ne pas transporter ni indexer d'événements inutiles ;
- **liste blanche** pour les journaux bavards : 23 Event ID seulement sont collectés dans le
  journal Sécurité ;
- **liste noire** pour la création de processus, afin qu'aucun processus inconnu ne passe
  inaperçu ;
- **redondance sur les points critiques** : l'événement 4688 est conservé en plus de Sysmon 1,
  pour garder la visibilité si un attaquant arrête Sysmon ;
- **journaliser l'effacement des journaux** (1102, 104, clés Auditd `audit_log_tamper`,
  `log_delete`).

Le tableau 1.2 résume le lien entre les sources retenues et les règles de corrélation.

*Tableau 1.2 – Couverture des techniques MITRE par les sources de l'axe 1*

| Technique (règle M2) | Sources qui l'alimentent |
|----------------------|--------------------------|
| T1110 – brute force puis succès | Security 4625 → 4624, 4776, 4740 ; Apache (login DVWA) ; auth.log |
| T1021.002 – PsExec | Sysmon 1, 11 (`PSEXESVC.exe`), 17/18 (canal nommé), 3 (port 445) ; Security 5140/5145, 4697 ; System 7045 |
| T1548 – élévation de privilèges | Sysmon 1 (niveau d'intégrité), 12/13 (clés UAC) ; Security 4672, 4732 ; Auditd `priv_esc` |
| T1048 – exfiltration DNS | Sysmon 22 ; Auditd `susp_dns` |
| T1136 / T1053 – compte, persistance | Security 4720, 4732, 4698 ; Sysmon 11 (Tasks) ; Auditd `identity`, `cron` ; FIM |

Le bruit exclu est lui aussi justifié : processus de maintenance Windows identifiés par leur
**chemin complet** (un malware nommé `SearchIndexer.exe` placé ailleurs reste visible),
requêtes DNS vers les domaines Microsoft, ouvertures de session de service (4624 type 5) et
de comptes machine, messages Auditd sans valeur (`CWD`, `EOE`). Ces trois dernières
exclusions sont appliquées côté manager par des règles de niveau 0
(`rules/m1_filtrage_bruit.xml`, ID 100900-100902).

### 1.3.7 Parsing et normalisation

Le parsing est réalisé par les décodeurs du manager **avant l'indexation** :
`windows_eventchannel` pour tous les journaux Windows (champs `data.win.system.*` et
`data.win.eventdata.*`), `auditd` (champs `data.audit.*`, dont la clé), `web-accesslog` pour
Apache (`data.srcip`, `data.url`, `data.id`). Le bon découpage a été vérifié avec
`wazuh-logtest` (figure 1.7).

Par défaut, Wazuh n'indexe que les alertes. Pour disposer de **tous** les événements
normalisés (preuve de collecte et forensique), l'archivage JSON a été activé avec l'axe 2
(`scripts/manager/enable_archives.sh` : `logall_json` et index `wazuh-archives-*`).

Enfin, le script `wazuh_to_ecs.py` convertit les documents en ECS (tableau dans
`docs/normalisation.md`). Il calcule aussi des champs agrégés `related.ip`, `related.hash`,
`related.hosts` et `related.user`, sur lesquels l'axe 3 réalise le matching des IoC. Ce
document de correspondance des champs constitue le livrable « noms des champs » remis à M2
en fin de semaine 2.

*Figure 1.7 – Décodage d'une ligne Apache par wazuh-logtest* (`axe1_logtest_[date].png`)
*Figure 1.8 – Alerte Wazuh convertie en ECS* (`axe1_ecs_[date].png`)

## 1.4 Résultats et preuves

La remontée des journaux a été prouvée par une procédure reproductible
(`docs/preuves_et_captures.md`) :

1. génération d'événements de test inoffensifs et marqués (`99_generate_test_events`) :
   cinq échecs de connexion, création puis suppression d'un compte ajouté aux
   administrateurs, tâche planifiée, requêtes DNS, bloc de script PowerShell, clé Run ;
   côté Linux, création de compte, cron, outils réseau et requêtes web suspectes vers DVWA ;
2. recherche de ces événements dans le dashboard par leur marqueur ;
3. contrôle sur le manager (`scripts/verify/verify_logs.sh`) : état des agents, dernier
   événement reçu par source, volume indexé par agent et par source.

*Tableau 1.3 – Résultats de la vérification de collecte* [à compléter]

| Source | Agent | Événement de test retrouvé | Délai d'arrivée |
|--------|-------|----------------------------|-----------------|
| Security (4625, 4720, 4732, 4698) | WIN-CIBLE | oui (9 alertes, dont 5 des règles de M2) | environ 1 s |
| Sysmon (1, 3, 13, 22) | WIN-CIBLE | [oui/non] | [x s] |
| PowerShell 4104 | WIN-CIBLE | [oui/non] | [x s] |
| Auditd (identity, cron, susp_tool) | dvwa-web, kali-att | [oui/non] | [x s] |
| Apache access.log | dvwa-web | [oui/non] | [x s] |
| FIM (/etc/passwd, clé Run) | tous | [oui/non] | [x s] |

*Tableau 1.4 – Effet du filtrage sur le volume* [mesures semaine 3]

| Source | Événements/heure sans filtre | Avec filtre | Réduction |
|--------|------------------------------|-------------|-----------|
| Security | [ ] | [ ] | [ ] % |
| Sysmon | [ ] | [ ] | [ ] % |
| Auditd | [ ] | [ ] | [ ] % |

*Figures 1.9 à 1.11 – Événements de test dans le dashboard (Windows, Linux) et sortie de
`verify_logs.sh`*

## 1.5 Difficultés rencontrées et limites

**Difficultés** [à adapter selon votre expérience] :

- *Réseau entre PC* : l'isolation des clients sur certains Wi-Fi empêche le mode pont ;
  Tailscale a résolu le problème sans ouvrir de port sur les box.
- *Version des agents* : un agent plus récent que le manager est refusé ; la version est
  désormais un paramètre des scripts et bloquée par `apt-mark hold`.
- *Doublons Windows* : la configuration locale par défaut de l'agent collecte déjà le journal
  Sécurité ; sans la retirer, chaque événement aurait été reçu deux fois. Le déploiement réel
  a montré le même doublon pour le journal Système, retiré lui aussi.
- *Bruit DNS de Sysmon* : Sysmon enregistrait ses propres résolutions inverses (`.arpa`), ce
  qui pouvait fausser la détection d'exfiltration DNS ; l'option `DnsLookup` a été désactivée.
- *Volume Sysmon* : la configuration initiale générait trop d'événements pour la VM de 2 Go ;
  la désactivation de l'ID 7 et l'exclusion des processus de maintenance ont été nécessaires.
- *Langue de Windows* : les noms des sous-catégories d'audit et des groupes changent selon la
  langue ; l'utilisation des GUID et des SID rend les scripts indépendants de la langue.
- *Conteneur DVWA* : les processus du conteneur apparaissent sur l'hôte sans utilisateur
  d'audit (`auid` non défini), d'où la règle dédiée à l'uid 33.

**Limites** :

- Une seule machine Windows, sans contrôleur de domaine : pas de journaux Active Directory
  (Kerberos 4768/4769, réplication), donc pas de détection de Kerberoasting ou DCSync.
- Le chiffrement agent → manager est assuré, mais les journaux restent modifiables par un
  administrateur local avant leur envoi ; Auditd immuable (`-e 2`) n'est activé que pour la
  démonstration.
- La normalisation ECS est faite par un script externe et non dans le pipeline d'ingestion de
  l'indexer, pour ne pas modifier le gabarit d'index de Wazuh.
- Le filtrage repose sur des listes d'exclusion qu'un attaquant informé pourrait exploiter
  (par exemple en usurpant un chemin exclu s'il obtient les droits d'écriture dans
  `System32`).
- La conservation est limitée par le disque de la VM SIEM (environ [30] jours).

Des pistes d'amélioration sont données dans la conclusion générale : ajout d'un contrôleur de
domaine, Sysmon for Linux, ingestion ECS native via un pipeline OpenSearch, et réduction
continue du bruit à partir des statistiques du dashboard.

## Sources

- Microsoft Sysinternals, *Sysmon* – documentation officielle.
- SwiftOnSecurity, *sysmon-config* – github.com/SwiftOnSecurity/sysmon-config.
- O. Hartong, *sysmon-modular* – github.com/olafhartong/sysmon-modular.
- F. Roth (Neo23x0), *auditd best practice rules* – github.com/Neo23x0/auditd.
- Wazuh, *Documentation 4.x* : agents, configuration centralisée, décodeurs, wazuh-logtest.
- Microsoft, *Advanced security audit policy settings* et *Events to monitor*.
- ANSSI, *Recommandations de sécurité pour la journalisation des systèmes Microsoft Windows* ;
  *Recommandations de configuration d'un système GNU/Linux*.
- MITRE ATT&CK, attack.mitre.org.
- Elastic, *Elastic Common Schema (ECS) Reference*.
