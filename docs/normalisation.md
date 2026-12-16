# Parsing et normalisation des logs (Axe 1 – M1)

## 1. Le problème

Chaque source écrit dans son propre format :

| Source | Format brut | Exemple d'adresse IP source |
|--------|-------------|------------------------------|
| Journal Sécurité Windows | XML (EVTX) | `<Data Name="IpAddress">192.168.1.40</Data>` |
| Sysmon | XML (EVTX) | `<Data Name="SourceIp">...` |
| Auditd | `clé=valeur` sur plusieurs lignes liées par un ID | `addr=192.168.1.40` |
| Apache | texte « combined » | `192.168.1.40 - - [16/Dec/2026:10:11:30 +0000] "GET ..."` |

Sans normalisation, une même question (« qu'a fait l'IP 192.168.1.40 ? ») demande
quatre requêtes différentes, et les règles de corrélation / le matching CTI deviennent fragiles.

## 2. Chaîne de normalisation mise en place

```
 Source ──► Agent Wazuh ──► Décodeur (manager) ──► JSON Wazuh ──► Indexer (wazuh-alerts-*, wazuh-archives-*)
                                                        │
                                                        └──► wazuh_to_ecs.py ──► NDJSON ECS (CTI M3, forensique M4)
```

### Étape 1 – Parsing par les décodeurs Wazuh (avant indexation)

| Source | `log_format` agent | Décodeur manager | Champs produits |
|--------|--------------------|------------------|-----------------|
| Security / System / PowerShell / Defender | `eventchannel` | `windows_eventchannel` | `data.win.system.*`, `data.win.eventdata.*` |
| Sysmon | `eventchannel` | `windows_eventchannel` | `data.win.eventdata.image`, `commandLine`, `hashes`, `queryName`... |
| Auditd | `audit` | `auditd` | `data.audit.type`, `key`, `exe`, `execve.a0..aN`, `auid`, `euid`, `success` |
| Apache | `apache` | `web-accesslog` | `data.srcip`, `data.url`, `data.protocol` (méthode), `data.id` (code HTTP) |
| auth.log | `syslog` | `sshd`, `sudo`, `pam` | `data.srcip`, `data.dstuser`, `data.srcuser` |

Le résultat est un **document JSON unique par événement**, avec horodatage normalisé
(`timestamp` ISO 8601), identification de la machine (`agent.id/name/ip`), libellés
(`agent.labels.projet`, `role`) et, après analyse, la règle et la technique MITRE (`rule.mitre.id`).

Vérification du parsing (sur le manager) :
```bash
sudo /var/ossec/bin/wazuh-logtest
# coller une ligne brute, par ex. la ligne Apache ci-dessus : la phase 2 affiche les champs décodés
```

### Étape 2 – Indexation de tous les événements

Par défaut Wazuh n'indexe que les **alertes** (règle de niveau ≥ 3). Pour prouver la
remontée de tous les logs et garder les preuves, `scripts/manager/enable_archives.sh`
active `logall_json` + l'index `wazuh-archives-*` (à valider avec M2, propriétaire du SIEM).

### Étape 3 – Alignement ECS (Elastic Common Schema)

`scripts/normalisation/wazuh_to_ecs.py` convertit les documents Wazuh en ECS 8.x.

| Champ ECS | Windows Security | Sysmon | Auditd | Apache |
|-----------|------------------|--------|--------|--------|
| `@timestamp` | `timestamp` | `timestamp` | `timestamp` | `timestamp` |
| `host.name` | `agent.name` | `agent.name` | `agent.name` | `agent.name` |
| `event.code` | `win.system.eventID` | `win.system.eventID` | `audit.type` | – |
| `event.category` / `event.action` | table 4625 → `authentication` / `logon-failed` | table 1 → `process` / `process-created` | `audit.key` | `web` |
| `event.outcome` | selon Event ID | – | `audit.success` | code HTTP ≥ 400 → `failure` |
| `user.name` | `eventdata.targetUserName` | `eventdata.user` (après `\`) | `audit.acct` | – |
| `source.ip` | `eventdata.ipAddress` | `eventdata.sourceIp` | `audit.addr` | `data.srcip` |
| `destination.ip` / `.port` | – | `destinationIp` / `destinationPort` | – | – |
| `process.executable` | `newProcessName` | `image` | `audit.exe` | – |
| `process.command_line` | `commandLine` | `commandLine` | `execve.a0 … aN` | – |
| `process.parent.executable` | `parentProcessName` | `parentImage` | – | – |
| `process.hash.md5/sha256` | – | `hashes` (découpé) | – | – |
| `dns.question.name` | – | `queryName` | – | – |
| `url.original`, `http.*` | – | – | – | `data.url`, `data.protocol`, `data.id` |
| `threat.technique.id` | `rule.mitre.id` | `rule.mitre.id` | `rule.mitre.id` | `rule.mitre.id` |
| `related.ip/hash/user/hosts` | agrégats pour le matching d'IoC (Axe 3) | | | |

Utilisation :
```bash
# Démonstration sur les exemples fournis
python3 scripts/normalisation/wazuh_to_ecs.py scripts/normalisation/samples/alerts_sample.json --pretty
# Sur le manager, en temps réel
sudo tail -F /var/ossec/logs/alerts/alerts.json | python3 scripts/normalisation/wazuh_to_ecs.py - > /tmp/alerts_ecs.ndjson
```

## 3. Ce que cela apporte aux autres axes

| Axe | Bénéfice |
|-----|----------|
| M2 – corrélation | Noms de champs documentés (ce document = livrable « noms des champs », fin semaine 2) |
| M3 – CTI | Champs stables pour le matching : `related.ip`, `related.hash`, `related.hosts`, `url.original` |
| M4 – réponse à incident | Export ECS des événements d'un hôte pour reconstruire la chronologie |

## 4. Champs utiles pour les règles de M2 (référence rapide)

| Besoin | Champ Wazuh à utiliser dans `<field name="...">` |
|--------|--------------------------------------------------|
| Event ID Windows | `win.system.eventID` |
| Type de logon | `win.eventdata.logonType` |
| Compte ciblé | `win.eventdata.targetUserName` |
| IP source (Security) | `win.eventdata.ipAddress` |
| Processus (Sysmon) | `win.eventdata.image`, `win.eventdata.commandLine`, `win.eventdata.parentImage` |
| Niveau d'intégrité | `win.eventdata.integrityLevel` |
| Requête DNS | `win.eventdata.queryName` |
| Canal nommé | `win.eventdata.pipeName` |
| Clé de registre | `win.eventdata.targetObject` |
| Clé Auditd | `audit.key` |
| Commande Auditd | `audit.exe`, `audit.execve.a0`, `audit.execve.a1`... |
| Apache | `srcip`, `url`, `id` (code HTTP) |
