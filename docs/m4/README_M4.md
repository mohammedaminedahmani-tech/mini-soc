# Axe 4 — Incident Response
**Projet Mini-SOC | ENSA Fès | Ayman Lebbar (M4) | 22 décembre 2026**

Objectif : qualifier les alertes, préserver les preuves, préparer trois procédures et démontrer une remédiation manuelle sur un compte de laboratoire dédié.

## Livrables
- [Playbook ransomware](playbooks/ransomware.md)
- [Playbook phishing](playbooks/phishing.md)
- [Playbook compte administrateur](playbooks/admin-compromise.md)
- [Fiche IR-001](incident-report.pdf)
- [Synthèse forensic](forensic-summary.md)
- [Index des captures anonymisées](evidence/README.md)
- [Script de triage](../../scripts/m4/triage_windows.ps1)
- [Chapitre 5](../../rapport/m4/Chapitre_5_M4.docx) et [conclusion](../../rapport/m4/Conclusion_generale.docx)
- [Guide de publication GitHub](GUIDE_PUSH.md)
- [Diapositives 12 à 15](../../ppt/m4/Axe_4_M4.pptx) et [scénario](../../ppt/m4/Scenario_demonstration.md)

## Résultats vérifiés
- 15 fichiers collectés ; 14/14 empreintes concordantes ; 2 798 événements dans le CSV.
- 10 échecs 4625 depuis la source de test ; deux sessions 4624 anonymes depuis cette même source. Aucune session réussie du compte administrateur depuis cette source n’est établie dans le CSV.
- Règle 100100 : trois alertes sur la période affichée ; deux alertes rapprochées correspondent aux deux séries observées dans le triage.
- Règle 100202 : un indicateur DNS de laboratoire, sans preuve d’exfiltration.
- Réinitialisation et contrôle des privilèges de test-axe4 : réalisés localement ; événement 4724 dans le journal Windows. Wazuh affiche 60109, 100140 et 60110, mais la recherche directe 4724 est restée vide.
- Nettoyage du compte de test et statut Active de WIN-CIBLE : attestés. Aucun blocage automatique démontré.

## Périmètre et confidentialité
Les trois playbooks sont des procédures documentées ; seul le scénario de gestion de compte a été partiellement pratiqué. La démonstration défensive ne constitue pas une compromission réelle. Active Response est facultative suivant le cahier des charges officiel, et reste non activée/testée. Une démo collective de bout en bout reste à répéter. Le dépôt est public : ne jamais y déposer les archives brutes, secrets, journaux EVTX, exports nominatifs ou captures originales. Les captures jointes sont caviardées. Les originaux sont conservés par l’équipe dans un espace autorisé.

## Utilisation du script
Le script fourni par l’équipe est un outil de lecture/collecte, à exécuter uniquement par un administrateur autorisé sur une machine de laboratoire, selon la politique PowerShell locale. Il génère des CSV, des exports EVTX et un manifeste SHA-256 avant compression. Les résultats contiennent des données sensibles. La collecte déjà réalisée suffit pour l’analyse ; il n’est pas nécessaire de la relancer. La version jointe reprend le script transmis, avec retrait du commentaire de contournement de politique. Sa réexécution n’a pas été testée ici.

Source : Projet_final_IM_SOC.pdf, Axe 4 (p. 2–3), archive de triage du 22/12/2026 et captures fournies par l’équipe.
