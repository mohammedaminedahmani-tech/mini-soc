# Démonstration collective (à répéter)
Durée proposée : 5 à 7 minutes. Les captures disponibles documentent des étapes déjà effectuées, non une vidéo de démonstration continue.

1. M1 : présenter la collecte sur WIN-CIBLE et l’agent actif.
2. M2 : présenter l’alerte 100100 existante et sa sévérité ; montrer la corrélation dans le dashboard.
3. M3 : présenter l'indicateur DNS de laboratoire et l’alerte 100202. Pour une démonstration live, utiliser uniquement un événement synthétique inoffensif approuvé par l’enseignant ; les alertes enregistrées servent de solution de secours.
4. M4 : qualifier l’incident (tentative, compromission non établie), présenter la chronologie et les 14 empreintes concordantes. Montrer la réinitialisation du compte dédié et le contrôle des droits à partir des captures E04–E06.
5. M4 : montrer les trois alertes de compte E07, la suppression E08, le statut actif E10. Expliquer l’absence de blocage et l’absence de preuve de remontée directe 4724.
6. Répondre aux questions : trois playbooks préparés, limites temporelles et de rétention, automatisation non testée.

## Discours M4 (environ 2 minutes)
« Mon rôle consiste à traiter les alertes après leur détection. J'ai rédigé trois playbooks couvrant six phases, puis étudié une suspicion d’accès au compte administrateur. Les 10 échecs dans la chronologie et les alertes Wazuh attestent la tentative, sans démontrer une connexion administrateur réussie. Le triage compte 2 798 événements et les 14 empreintes correspondent au manifeste. Pour illustrer une réponse proportionnée, nous avons choisi un compte dédié. Amine a réinitialisé son mot de passe, vérifié qu’il était simple utilisateur et conservé les événements Windows 4720 et 4724. Le SIEM affiche trois alertes de gestion de compte correspondantes. Après suppression du compte de test, l’agent est actif. Cette démonstration documente une remédiation préventive, sans présenter une compromission ni un blocage automatique comme confirmés. »

## Vidéo de secours
Enregistrer une répétition réelle avec les quatre membres et le dashboard, en masquant toute donnée sensible. Le montage de captures existantes peut illustrer les résultats, mais ne doit pas être présenté comme une vidéo continue qui n’a pas été enregistrée.
