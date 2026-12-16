# Architecture du mini-SOC (Axe 1 – M1)

## 1. Vue d'ensemble

Le mini-SOC repose sur 4 machines virtuelles réparties sur les PC des 4 membres
(8 Go de RAM chacun) et reliées par un réseau commun (réseau en pont sur le même
Wi-Fi, ou réseau overlay Tailscale / ZeroTier).

```mermaid
flowchart LR
    subgraph ATT["Zone attaquant (PC M3)"]
        KALI["Kali Linux (sans GUI)<br/>Atomic Red Team / outils offensifs<br/>+ scripts CTI<br/>agent Wazuh + Auditd"]
    end

    subgraph CIBLES["Zone cibles"]
        WIN["Windows 10/11 cible (PC M1)<br/>Sysmon + stratégie d'audit<br/>agent Wazuh"]
        DVWA["Ubuntu + Docker (PC M4)<br/>DVWA (Apache/PHP/MariaDB)<br/>Auditd + agent Wazuh"]
    end

    subgraph SOC["Zone SOC (PC M2)"]
        MGR["Wazuh manager<br/>(analyse, décodeurs, règles)"]
        IDX["Wazuh indexer<br/>(OpenSearch)"]
        DSH["Wazuh dashboard<br/>(HTTPS 443)"]
        MGR -- "Filebeat 9200" --> IDX
        DSH -- "9200" --> IDX
    end

    KALI -. "attaques simulées" .-> WIN
    KALI -. "attaques web" .-> DVWA

    WIN -- "1514/TCP événements (AES)" --> MGR
    DVWA -- "1514/TCP" --> MGR
    KALI -- "1514/TCP" --> MGR
    WIN -- "1515/TCP enrôlement" --> MGR
    DVWA -- "1515/TCP" --> MGR
    KALI -- "1515/TCP" --> MGR

    ANALYSTE(["Analyste SOC<br/>(navigateur)"]) -- "HTTPS 443" --> DSH
```

Une version image du schéma (pour le rapport) est disponible : `docs/architecture.svg`.

## 2. Inventaire des machines

| VM | Hébergée par | OS | RAM | Rôle | Composants de collecte |
|----|--------------|----|-----|------|------------------------|
| `soc-wazuh` | M2 | Ubuntu Server 22.04/24.04 | 4 Go | SIEM tout-en-un | Wazuh manager + indexer + dashboard |
| `win-cible` | M1 | Windows 10/11 (ou Server 2019/2022) | 2 Go | Poste cible (mouvement latéral, élévation, persistance) | Sysmon (config mini-SOC), stratégie d'audit avancée, journalisation PowerShell, agent Wazuh |
| `dvwa-web` | M4 | Ubuntu Server + Docker | 1 Go | Serveur web vulnérable | DVWA (Docker), Auditd, agent Wazuh (logs Apache + audit) |
| `kali-att` | M3 | Kali Linux (sans interface graphique) | 1,5 Go | Attaquant + scripts CTI | Auditd + agent Wazuh (traçabilité des tests) |

## 3. Plan d'adressage (exemple à adapter)

Les adresses dépendent du réseau utilisé. Il faut **fixer les IP** (réservation DHCP
sur la box ou IP statique) pour que les agents retrouvent toujours le manager.

| Machine | Réseau en pont (exemple) | Tailscale (exemple) |
|---------|--------------------------|---------------------|
| soc-wazuh | 192.168.1.10 | 100.64.0.10 |
| win-cible | 192.168.1.20 | 100.64.0.20 |
| dvwa-web | 192.168.1.30 | 100.64.0.30 |
| kali-att | 192.168.1.40 | 100.64.0.40 |

> Dans tous les scripts, l'adresse du manager est un paramètre (`WAZUH_MANAGER`),
> rien n'est codé en dur.

## 4. Flux réseau à autoriser

| Source | Destination | Port | Protocole | Usage |
|--------|-------------|------|-----------|-------|
| Tous les agents | soc-wazuh | 1514 | TCP | Envoi des événements (chiffré AES) |
| Tous les agents | soc-wazuh | 1515 | TCP | Enrôlement des agents (authd) |
| Poste analyste | soc-wazuh | 443 | TCP | Dashboard Wazuh (HTTPS) |
| soc-wazuh (local) | soc-wazuh | 9200 | TCP | Manager/Dashboard → Indexer |
| soc-wazuh (local) | soc-wazuh | 55000 | TCP | API Wazuh (dashboard) |
| kali-att | win-cible, dvwa-web | variés | TCP/UDP | Attaques simulées (M3) |

## 5. Chaîne de traitement d'un événement

1. **Génération** : Sysmon / journal Sécurité Windows / Auditd / Apache produisent l'événement.
2. **Filtrage à la source** : la configuration Sysmon, les requêtes XPath de l'agent
   et les règles Auditd ne retiennent que les événements utiles (voir
   `docs/politique_journalisation.md`).
3. **Collecte et transport** : l'agent Wazuh lit le canal / le fichier et l'envoie
   au manager (TCP 1514, chiffré).
4. **Parsing et normalisation** : le manager décode l'événement (décodeurs
   `windows_eventchannel`, `auditd`, `web-accesslog`) en champs JSON structurés
   (`data.win.*`, `data.audit.*`, `data.srcip`...). Voir `docs/normalisation.md`.
5. **Analyse** : règles Wazuh + règles de corrélation MITRE (M2) + matching CTI (M3).
6. **Indexation** : les alertes (`alerts.json`) sont envoyées par Filebeat à
   l'indexer (index `wazuh-alerts-4.x-*`), puis visualisées dans le dashboard.
7. **Réponse** : Active Response / playbooks (M4).
