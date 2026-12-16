# Introduction générale

## Contexte

Les organisations font face à des attaques de plus en plus rapides : entre la compromission
initiale et le mouvement latéral, il s'écoule souvent moins d'une heure. Dans ce contexte, la
capacité à **détecter** une intrusion et à **y répondre** de façon organisée devient aussi
importante que la prévention. C'est le rôle du **SOC** (*Security Operations Center*) :
centraliser les journaux d'événements, les analyser en continu, lever des alertes pertinentes
et piloter la réponse à incident.

Mettre en place un SOC complet suppose des moyens importants (licences SIEM, équipes 24/7).
Ce projet propose de reproduire, à l'échelle d'un laboratoire et uniquement avec des outils
open source, la chaîne complète d'un SOC : de la génération du journal sur un poste jusqu'à
l'application d'un playbook de réponse.

## Objectifs

Le projet vise à concevoir, déployer et démontrer un **mini-SOC** capable de :

1. **Collecter et normaliser** les journaux de plusieurs systèmes hétérogènes (Windows, Linux,
   serveur web) selon une politique de journalisation justifiée ;
2. **Détecter** des comportements malveillants grâce à un SIEM open source (Wazuh) et à des
   règles de corrélation alignées sur le référentiel **MITRE ATT&CK** ;
3. **Enrichir** les alertes par du renseignement sur la menace (CTI : AbuseIPDB, AlienVault OTX,
   VirusTotal) ;
4. **Répondre** aux incidents à l'aide de playbooks structurés en six phases et d'un
   confinement automatisé ;
5. **Démontrer** l'ensemble sur un scénario d'attaque simulé de bout en bout.

## Organisation de l'équipe

Le projet a été réparti en quatre axes, chacun sous la responsabilité d'un membre qui le
réalise, le documente et le présente, tous les membres relisant et maîtrisant l'ensemble.

| Membre | Axe | Responsabilité |
|--------|-----|----------------|
| M1 | Axe 1 | Infrastructure et Log Management : VM, réseau, Sysmon, Auditd, agents, politique de journalisation, normalisation |
| M2 | Axe 2 | SIEM, corrélation et dashboard : serveur Wazuh, 5 règles MITRE, tableaux de bord |
| M3 | Axe 3 | Threat Intelligence et simulation d'attaque : intégration CTI, ingestion d'IoC, scénario d'attaque |
| M4 | Axe 4 | Réponse à incident : 3 playbooks, forensique, containment automatisé |

Le travail s'est déroulé sur cinq semaines, avec deux points d'équipe hebdomadaires de
15 minutes, un dépôt Git commun (`configs/`, `rules/`, `scripts/`, `playbooks/`, `docs/`,
`rapport/`, `ppt/`) et une relecture croisée systématique de chaque livrable. Les interfaces
entre axes ont été formalisées : M1 fournit à M2 les logs et la liste des champs normalisés
(fin de semaine 2), M2 fournit à M3 les techniques à simuler et à M4 les niveaux d'alerte,
M3 fournit à M2 les alertes enrichies par la CTI, et M4 diffuse playbooks et scripts de
confinement.

## Plan du rapport

Le **chapitre 1** présente l'architecture et la gestion des journaux. Le **chapitre 2** décrit
le déploiement du SIEM et les règles de corrélation. Le **chapitre 3** traite de l'intégration
de la Threat Intelligence et le **chapitre 4** du scénario d'attaque et des résultats de la
démonstration. Le **chapitre 5** est consacré à la réponse à incident. Une conclusion dresse le
bilan, les limites et les perspectives ; les configurations, scripts et règles figurent en annexe.
