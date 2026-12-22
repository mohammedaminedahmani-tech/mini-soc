# Synthèse forensique IR-001
Source privée : archive triage WIN-CIBLE du 22/12/2026, CSV 09_chronologie, manifeste SHA-256 et journal Active Response. Aucun fichier brut n’est déposé ici.

| ID | Événements dans le CSV | Description |
|---|---:|---|
| 4688 | 1177 | Création de processus Windows |
| 1 | 627 | Création de processus Sysmon |
| 11 | 540 | Création de fichiers Sysmon |
| 22 | 128 | Requêtes DNS Sysmon |
| 4624 | 123 | Ouvertures de session réussies |
| 4672 | 113 | Privilèges spéciaux |
| 3 | 77 | Connexions réseau Sysmon |
| 4625 | 10 | Échecs de connexion |
| 7045 | 3 | Installation de service |
| **Total** | **2798** | CSV uniquement |

Vérification : 14 empreintes recalculées et concordantes sur 14 entrées ; archive de 15 fichiers dont manifeste. Les empreintes établissent la concordance avec le manifeste, pas l'authenticité absolue des traces.

Le CSV contient 10 échecs associés à la source de test et deux succès de type ANONYMOUS LOGON, pas de connexion réussie du compte administrateur depuis cette source. Aucune occurrence 4720 ou 4732 dans ce CSV initial, antérieur à la remédiation. Les données EVTX brutes n'ont pas été intégralement décodées. L'horloge Windows présente un décalage apparent d’une heure avec Wazuh ; heures conservées dans leur référentiel. Le journal initial montre un redémarrage Wazuh, non un blocage. Le domaine de test CTI et les échecs ne sont pas reliés causalement par les preuves disponibles.
