# Projet Mini-SOC — État d'avancement (Axes 1 à 3) & Feuille de route M4 (Axe 4)

Ce document récapitule l'architecture technique déployée par **M1, M2 et M3**, les règles d'alerte actives dans Wazuh, ainsi que l'ensemble des tâches et livrables attendus pour **M4 (Incident Response & Containment)**.

## 1. Architecture & Topologie Réseau Déployée (Axes 1, 2 & 3)

Toutes les machines communiquent via le réseau privé chiffré **Tailscale**. Les snapshots système sont à jour.

| Hôte | IP Tailscale | Responsable | Rôle & Services actifs | 
| ----- | ----- | ----- | ----- | 
| **`socwazuh`** | `100.87.28.106` | **M2** (Fatine) | **Serveur Central SIEM** (Ubuntu Server) : Wazuh Manager, Wazuh Indexer (OpenSearch), Wazuh Dashboard (`https://100.87.28.106`), scripts CTI (`cron`), listes CDB, intégration VirusTotal. | 
| **`WIN-CIBLE`** | `100.70.159.31` | **M1** (Amine) | **Poste Cible Windows 10** (Agent ID `001`, user `labadmin`) : Agent Wazuh, collecte `EventChannel` (Sécurité `4625`/`4688`), **Sysmon** (Event ID 3 réseau, Event ID 11 fichiers, Event ID 22 DNS), FIM. | 
| **`kali-1`** | `100.66.113.71` | **M3** (Ismail) | **Machine Offensive** (Kali Linux) : Simulation d'attaques (`crackmapexec`, `hydra`, `ssh`) et IP source référencée comme IoC malveillant dans la CTI. | 

## 2. Résumé Technique des 3 Parties Réalisées

### Axe 1 — Infrastructure & Log Management (M1 — Amine)

* **Collecte Windows & Linux :** Agent Wazuh connecté sur `WIN-CIBLE` (`001`) remontant les événements Windows Security (`EventChannel`) et **Sysmon** (`Microsoft-Windows-Sysmon/Operational`).

* **Surveillance d'intégrité (FIM) :** Module `syscheck` actif sur les répertoires critiques Windows et Linux.

* **Normalisation :** Décodage natif JSON/Windows EventChannel opérationnel avant indexation dans OpenSearch.

### Axe 2 — SIEM, Corrélation & Dashboard (M2 — Fatine)

* **Stack Wazuh complète :** Manager, Indexer et Dashboard fonctionnels sur `100.87.28.106`.

* **Règles personnalisées actives (groupe `minisoc` / `m2`) :**

  * **Règle `100100` (Niveau 10 — MITRE `T1110`) :** Détection d'attaque par force brute (5 échecs d'authentification `4625` / `STATUS_LOGON_FAILURE` depuis une même IP source, validée avec `crackmapexec` depuis `100.66.113.71`).

  * **Règles Sysmon natives corrélées :** `92106` (mouvement latéral SMB, `T1021.002`), `92205` (création d'exécutable suspect par PowerShell, `T1105`), `67027` (création de processus `4688`).

### Axe 3 — Threat Intelligence & Simulation d'attaque (M3 — Ismail)

* **Ingestion automatisée des flux CTI :** Scripts alimentant les listes CDB Wazuh (`/var/ossec/etc/lists/`) à partir d'**AbuseIPDB** et **AlienVault OTX** via tâche planifiée `cron`, incluant les marqueurs de test (`100.66.113.71` et `exfil-lab.test`).

* **Règles de corrélation CTI (groupe `m3` / `cti`) :**

  * **Règle `100200` (Niveau 12 — MITRE `T1071`) :** Connexion entrante depuis une IP malveillante connue (`srcip` match CDB) — *validée sur `socwazuh`*.

  * **Règle `100201` (Niveau 12 — MITRE `T1071.001`) :** Connexion réseau sortante vers une IP malveillante (`destinationIp` Sysmon Event ID 3 match CDB).

  * **Règle `100202` (Niveau 12 — MITRE `T1071.004`) :** Résolution DNS vers un domaine C2 (`queryName` Sysmon Event ID 22 match CDB sur `exfil-lab.test`) — *validée sur `WIN-CIBLE`*.

* **Enrichissement Malware (FIM + API VirusTotal) :**

  * Couplage `<integration>` VirusTotal sur le groupe `syscheck`.

  * **Règle `87105` (Niveau 12 — MITRE `T1203`) :** Validée avec l'échantillon standard EICAR (**63 détections positives sur 66 moteurs antivirus**).

## 3. Ce que M4 doit réaliser (Axe 4 : Incident Response & Containment)

D'après la répartition du projet, voici les tâches techniques, rédactionnelles et de démonstration à accomplir pour l'**Axe 4** :

### A. Tâches Techniques & Bonus (Wazuh Active Response + Forensique)

1. **Hébergement cible complémentaire (si requis) :** Déployer le conteneur **DVWA** (Docker) sur la machine M4 et le relier au réseau Tailscale.

2. **Scripts de forensique rapide (Triage) :**

   * Préparer un script de collecte de preuves à chaud (sous Windows PowerShell et/ou Linux Bash) permettant d'extraire rapidement : processus actifs, connexions réseau établies (`netstat`), tâches planifiées, comptes utilisateurs locaux récents et journaux d'événements pour établir une chronologie d'incident.

3. **Containment automatisé via Wazuh Active Response (Bonus très valorisé) :**

   * Configurer le blocage automatique d'adresse IP attaquante (`firewall-drop` sur Linux ou `netsh` sur Windows) dans `/var/ossec/etc/ossec.conf` sur `socwazuh`.

   * **Déclencheurs à cibler (fournis par M2 et M3) :** déclencher l'Active Response sur les niveaux de sévérité $\ge 10$ ou directement sur les IDs de règles déjà validés :

     * **`100100`** (Brute force niveau 10)

     * **`100200` / `100201` / `100202`** (Alerte CTI niveau 12)

     * **`87105`** (Détection malware VirusTotal niveau 12)

   * Tester le blocage en direct : lancer une tentative depuis `kali-1` (`100.66.113.71`), vérifier que l'IP est automatiquement bloquée (timeout), puis capturer la preuve du blocage et du déblocage automatique après expiration du délai (`<timeout>`).

### B. Livrables Documentaires (Rapport & Slides)

1. **Rédaction des 3 Playbooks de réponse à incident :**

   * Scénario 1 : **Ransomware**

   * Scénario 2 : **Phishing avec charge utile malveillante**

   * Scénario 3 : **Compromission d'un compte administrateur**

   * *Structure obligatoire pour chaque playbook (les 6 phases) :* **1. Préparation** $\rightarrow$ **2. Identification** $\rightarrow$ **3. Endiguement (Containment)** $\rightarrow$ **4. Éradication** $\rightarrow$ **5. Récupération** $\rightarrow$ **6. Retour d'expérience (REX)**.

2. **Rédaction du Rapport (à remettre à M2 — Fatine pour assemblage) :**

   * **Chapitre 5 : Réponse à incident** (7 à 8 pages, suivant le gabarit commun : Objectif, Choix techniques, Mise en œuvre + captures, Résultats/preuves, Limites).

   * **Conclusion générale, limites et perspectives** du projet (1 à 2 pages).

   * **Annexes :** scripts de forensique, configuration `<active-response>` et playbooks détaillés.

3. **Slides PowerPoint (modèle fourni par M2 — Fatine) :**

   * **Slides 12 à 14 :** Réponse à incident (les 3 playbooks, forensique rapide, démonstration du containment automatisé).

   * **Slide 15 :** Bilan global, difficultés rencontrées et perspectives d'évolution du Mini-SOC.

### C. Rôle lors de la Soutenance & Démo Live

* **Relecture croisée :** Relire le **Chapitre 1 (M1 — Amine)** avant la remise finale (vérification technique, cohérence, captures, orthographe).

* **Démo en direct (Étape 5) :** Appliquer le playbook suite aux alertes déclenchées par M3 (Ismail) / M2 (Fatine), exécuter la collecte forensique rapide et démontrer le containment/remédiation.

* **Vidéo de secours :** Enregistrer une capture vidéo complète de la démonstration de bout en bout (Étapes 1 à 5) en cas d'imprévu réseau le jour J.