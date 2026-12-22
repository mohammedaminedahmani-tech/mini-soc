# Playbook — Ransomware

**Déclencheur :** Activité anormale sur des fichiers, alerte de protection endpoint ou signalement utilisateur.

**Responsables :** M4 qualifie et documente ; le propriétaire de l’actif exécute et valide les actions autorisées ; M2 fournit les alertes.

## 1. Préparation

Identifier actifs et propriétaires, tenir des sauvegardes hors ligne vérifiées, prévoir un canal de communication et une procédure d’isolement autorisée.

**Preuves attendues :** Inventaire, état des sauvegardes, contacts.

## 2. Identification

Corréler alertes FIM, événements de processus et signalements. Déterminer les hôtes et fichiers affectés ; distinguer test, faux positif et incident confirmé.

**Preuves attendues :** Alertes, chronologie, empreintes, périmètre.

## 3. Endiguement

Faire isoler les actifs affectés par l’équipe habilitée et protéger les sauvegardes, sans détruire les traces.

**Preuves attendues :** Décision, heure, périmètre, contrôle de disponibilité.

## 4. Éradication

Après préservation des preuves, traiter le composant confirmé, corriger la cause et renouveler les secrets exposés si nécessaire.

**Preuves attendues :** Compte rendu des corrections et contrôle des autres actifs.

## 5. Récupération

Restaurer depuis une source saine, contrôler intégrité et services, puis reconnecter progressivement sous surveillance.

**Preuves attendues :** Résultats de restauration et agent SIEM actif.

## 6. REX

Établir la cause connue, les délais, les écarts et le plan de renforcement des sauvegardes.

**Preuves attendues :** Rapport final et responsables des actions.

## Clôture

Clôturer après validation des mesures, contrôle de récupération et documentation des limites. Procédure préparée ; aucune simulation ou exécution de ce scénario n’est revendiquée.
