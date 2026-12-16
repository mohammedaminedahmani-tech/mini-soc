# Contenu des slides 1 à 5 (présentées par M1, 4-5 min)

À recopier dans le modèle graphique commun fourni par M2.

---

## Slide 1 – Titre et équipe

**Mini-SOC open source : de la collecte des logs à la réponse à incident**
Projet d'Ingénierie – Gestion des incidents et SOC – 3IACN / GSCSI
Équipe : [M1] · [M2] · [M3] · [M4] — Encadrant : [nom] — [date]

*Oral (15 s)* : présentation de l'équipe et du sujet.

---

## Slide 2 – Contexte, objectifs, rôles

- **Contexte** : détecter vite et répondre de façon organisée, avec des outils open source
- **Objectifs** : collecter · détecter (MITRE ATT&CK) · enrichir (CTI) · répondre (playbooks) · démontrer
- **Rôles** :
  - M1 – Infrastructure & Log Management
  - M2 – SIEM, corrélation, dashboard
  - M3 – Threat Intelligence & simulation d'attaque
  - M4 – Réponse à incident & containment

*Visuel* : 4 pictogrammes alignés sur la chaîne « Collecter → Détecter → Enrichir → Répondre ».

*Oral (45 s)* : chaque axe alimente le suivant ; c'est la chaîne d'un vrai SOC.

---

## Slide 3 – Architecture globale

*Visuel* : `docs/architecture.svg` en pleine page.

Points à dire (1 min) :
- 4 VM réparties sur 4 PC (8 Go chacun) : Wazuh 4 Go, Windows 2 Go, Kali 1,5 Go, DVWA 1 Go
- Réseau commun : [pont Wi-Fi / Tailscale]
- Seuls flux de collecte : 1514 (événements chiffrés AES) et 1515 (enrôlement) vers le manager
- Configuration **centralisée** par groupes d'agents (windows / linux / dvwa)

---

## Slide 4 – Collecte des logs : les agents

| Machine | Ce qui produit les logs |
|---------|-------------------------|
| Windows | **Sysmon** (config dérivée de SwiftOnSecurity / sysmon-modular) + audit avancé + PowerShell 4104 |
| DVWA | **Auditd** (clés MITRE) + logs Apache du conteneur + FIM |
| Kali | Auditd + agent (traçabilité des tests) |

- Scripts d'installation **vérifiant les signatures** (Sysmon, MSI Wazuh)
- Parsing par les décodeurs Wazuh → **JSON**, puis alignement **ECS** (`source.ip`, `process.command_line`…)

*Visuel* : capture `axe1_agents_actifs` (3 agents verts).

*Oral (1 min 15)*.

---

## Slide 5 – Politique de journalisation

**Filtrer à la source, justifier chaque événement**

- Liste blanche : 23 Event ID Sécurité (4624/4625, 4720, 4698, 5145…)
- Liste noire : création de processus (tout sauf le bruit connu)
- Redondance : 4688 + Sysmon 1 (si l'attaquant coupe Sysmon)
- Bruit exclu et justifié : maintenance Windows, DNS Microsoft, logons de service
- Résultat : **–[x] % de volume** pour une couverture MITRE intacte

*Visuel* : mini-tableau « technique MITRE ↔ sources » (tableau 1.2 du rapport) ou graphique
avant/après filtrage.

*Oral (1 min 15)* : transition vers M2 : « ces événements normalisés alimentent maintenant
les règles de corrélation ».

---

## Démo (étape 2 – remontée des logs, M1)

1. Dashboard → Agents : les 3 agents actifs.
2. Discover, 5 dernières minutes, `agent.name:WIN-CIBLE` : événements Sysmon / Security
   générés par l'attaque de M3 qui vient d'être lancée.
3. Montrer un événement décodé (champs `data.win.eventdata.*`) puis passer la main à M2.

## Questions probables du jury (à préparer)

- Pourquoi Sysmon alors que Windows a déjà 4688 ? → hachages, réseau par processus, DNS, canaux nommés.
- Comment avez-vous choisi le bruit à exclure ? → mesure des volumes, chemins complets, justification écrite.
- Que se passe-t-il si l'agent est coupé ? → tampon local (journaux agrandis), alerte « agent déconnecté », 4688 redondant.
- Pourquoi ECS ? → requêtes et matching CTI identiques quelle que soit la source.
- Les logs peuvent-ils être falsifiés ? → transport chiffré, effacement journalisé (1102, Auditd), limite : admin local.
