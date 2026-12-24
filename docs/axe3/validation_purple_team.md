# Validation Expérimentale et Tests de Détection — Axe 3 (Threat Intelligence & Détection)

## 1. Architecture du Banc d'Essai et Méthodologie *Purple Team*

Afin d'évaluer la capacité du SIEM **Wazuh** à collecter, normaliser et corréler des signaux faibles et critiques face à des techniques d'intrusion modernes, une campagne de tests offensifs contrôlés a été menée selon une approche **Purple Team** alignée sur le référentiel **MITRE ATT&CK**.

L'infrastructure repose sur un réseau maillé chiffré (**Tailscale**) :
* **Poste Attaquant (`Kali Linux` — `100.66.113.71`) :** Suite offensive **Impacket v0.10.0** (`impacket-smbclient`, `impacket-psexec`, `impacket-wmiexec`) et utilitaires réseau natifs (nécessaires pour supporter les dialectes **SMBv2/SMBv3**).
* **Cible Supervisée (`WIN-CIBLE` — `100.70.159.31`) :** Poste Windows exécutant l'agent Wazuh (journaux `Security`, `System`, PowerShell et **Windows Defender Antimalware**). Activation de `LocalAccountTokenFilterPolicy = 1` pour l'administration distante sur `ADMIN$` (tracée par la règle Wazuh **`91843`**, niv. 3).
* **Serveur SIEM & CTI (`socwazuh` — `100.87.28.106`) :** Wazuh Manager, Indexer et Dashboard intégrant les règles personnalisées (`m3_cti.xml`), les listes CDB Threat Intelligence (**AbuseIPDB** et **AlienVault OTX**) et l'API **VirusTotal** (règle `87105`).

---

## 2. Scénarios Simulés et Preuves Forensiques

### Phase 1 — Attaque par Force Brute et Authentification SMB (`T1110`)
* **Vecteur :** Rafale de 5 échecs d'authentification suivie d'une connexion valide (`labadmin`) sur le port TCP `445` via `impacket-smbclient`.
* **Détection Wazuh :** Règles **`92652`** (niv. 6 — *Successful Remote Logon Detected - NTLM*) et **`67028`** (niv. 3 — *Special privileges assigned to new logon*).

![Preuve T1110 Brute Force SMB](preuves/axe3_T1110_20261224.png)

---

### Phase 2 — Mouvement Latéral et Exécution Distante (`T1021.002`)
* **Vecteur :** Exécution distante via `impacket-psexec` (dépôt de `OqUFdOIy.exe` sur `ADMIN$` et création du service `qTgz`), suivie d'un pivot *fileless* via `impacket-wmiexec`.
* **Détection Wazuh :** Règles **`92650`** (niv. 12 — *New Windows Service Created to start from windows root path*), **`92218`** (niv. 6 — *Possible abuse of Windows admin shares*), **`92106`** (niv. 3) et **`92032`** (niv. 3). Blocage simultané du binaire par Windows Defender (**`62123`** niv. 12 et **`62124`** niv. 3).

![Preuve T1021.002 Mouvement Latéral](preuves/axe3_T1021_20261224.png)

---

### Phase 3 — Dépôt de Charge Malveillante et Sollicitation CTI (`T1204`)
* **Vecteur :** Écriture du fichier signature **EICAR** dans `C:\Users\Public\eicar.com` via PowerShell, accompagnée de requêtes vers des indicateurs CTI (`1.182.92.173:443` AbuseIPDB et `0neclaw.com` AlienVault OTX).
* **Détection Wazuh :** Règle critique **`92213`** (niv. 15 — *Executable file dropped in folder commonly used by malware*) et mise en quarantaine instantanée par Windows Defender (**`62123`**, niv. 12).

![Preuve Dépôt Malware EICAR](preuves/axe3_VT_87105_20261224.png)

---

### Phase 4 — Persistance et Élévation de Privilèges (`T1136.001`, `T1078`, `T1053.005`)
* **Vecteur :** Création du compte local `backdoor_m3` (`net user`), ajout au groupe `Administrateurs` (`net localgroup`) et création de la tâche planifiée `UpdaterM3` (`schtasks /create`).
* **Détection Wazuh :** Journaux d'audit Windows (`4720`, `4732`, `4698`) corrélés aux alertes **`67027`** (niv. 3) et **`92032`** (niv. 3 — *Suspicious Windows cmd shell execution*).

![Preuve Post-Exploitation et Persistance](preuves/axe3_post_exploit_20261224.png)

---

### Phase 5 — Exfiltration de Données par Tunnel DNS (`T1048.003`)
* **Vecteur :** Boucle automatisée de 12 requêtes `nslookup` vers des sous-domaines à forte entropie (`exfil-chunk-*.c2-test-m3.com`).
* **Détection Wazuh :** Rafale d'alertes **`92032`** (niv. 3) et **`67027`** (niv. 3) traçant l'exécution automatisée du client DNS.

![Preuve Exfiltration DNS](preuves/axe3_exfil_dns_20261224.png)

---

## 3. Tableau Récapitulatif de Corrélation

| Phase d'attaque | Technique MITRE ATT&CK | Outil / Vecteur | Règles Wazuh (Criticité) | Réaction EDR / Système |
| :--- | :--- | :--- | :--- | :--- |
| **1. Brute Force SMB** | `T1110` | `impacket-smbclient` (TCP/445) | **`92652`** (Niv. 6), **`67028`** (Niv. 3) | Journalisation session NTLM |
| **2. Mouvement latéral** | `T1021.002` | `impacket-psexec` & `wmiexec` | **`92650`** (Niv. 12), **`92218`** (Niv. 6), **`92032`** (Niv. 3) | Quarantaine `OqUFdOIy.exe` (**`62123`** Niv. 12) |
| **3. Dépôt malware & CTI** | `T1204` | PowerShell (`eicar.com`), `nslookup` | **`92213`** (Niv. 15) | Quarantaine EICAR (**`62123`** Niv. 12) |
| **4. Persistance & Privilèges** | `T1136.001`, `T1078`, `T1053.005` | `net user`, `net localgroup`, `schtasks` | Audit (`4720`, `4732`, `4698`), **`92032`** (Niv. 3) | Création compte et tâche journalisées |
| **5. Exfiltration DNS** | `T1048.003` | Boucle `nslookup` (12 requêtes) | **`92032`** (Niv. 3), **`67027`** (Niv. 3) | Rafale de processus `cmd.exe` / `nslookup.exe` |

---

## 4. Analyse Critique et Recommandations SOC

1. **Complémentarité SIEM/EDR et *Race Condition* VirusTotal (`87105`) :** Windows Defender met en quarantaine `eicar.com` en moins d'une seconde (`62123`), supprimant le fichier avant la fin de l'interrogation asynchrone VirusTotal. L'activation du FIM en temps réel (`realtime="yes"`) permet de garantir le calcul du hash SHA-256 avant quarantaine.
2. **Détection *Living-off-the-Land* :** Le basculement vers `impacket-wmiexec` et les binaires natifs (`net.exe`, `schtasks.exe`) reste intégralement tracé par les règles de création de processus (`92032`, `67027`).
3. **Adaptation des règles aux noms aléatoires Impacket :** Les versions récentes d'Impacket génèrent des noms de services aléatoires (ex. `qTgz`) au lieu de `PSEXESVC`, déclenchant la règle générique **`92650`** (niv. 12).
4. **Visibilité réseau DNS (Déploiement Sysmon) :** Windows ne journalise pas nativement le contenu des requêtes DNS ni les connexions sortantes par processus. Le déploiement de **Microsoft Sysmon** (activation de l'**Event ID 3** *NetworkConnect* et de l'**Event ID 22** *DnsQuery*) est recommandé pour exploiter pleinement les listes CDB AbuseIPDB/OTX (`100201`, `100202`) et les règles d'exfiltration DNS (`100130`, `100131`).

---

## 5. Remédiation Post-Test

L'ensemble des artefacts de test a été purgé de **`WIN-CIBLE`** après validation :
* `net user backdoor_m3 /delete`
* `schtasks /delete /tn "UpdaterM3" /f`