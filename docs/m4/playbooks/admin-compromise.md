# Playbook — Suspicion de compromission d’un compte administrateur

**Déclencheur :** Échecs d’authentification répétitifs, connexion inhabituelle ou changement de privilèges.

**Responsables :** M4 qualifie et documente ; le propriétaire de l’actif exécute et valide les actions autorisées ; M2 fournit les alertes.

## 1. Préparation

Identifier les comptes privilégiés, leurs propriétaires et les accès de secours. Prévoir la procédure de réinitialisation et de suspension autorisées.

**Preuves attendues :** Inventaire, autorisations et état initial.

## 2. Identification

Corréler 4625 et 4624, puis les modifications de comptes et de groupes. Vérifier l’identité du compte et l’origine des événements.

**Preuves attendues :** Règle 100100, chronologie et empreintes.

## 3. Endiguement

Décider selon les preuves : surveiller, restreindre l’accès ou isoler uniquement après accord du responsable lorsque la menace le justifie.

**Preuves attendues :** Décision et justification.

## 4. Éradication

Traiter les identifiants compromis et les droits non autorisés lorsque la compromission est établie. Dans le laboratoire, démontrer la réinitialisation d’un compte de test dédié.

**Preuves attendues :** Journal 4724 et vérification des groupes.

## 5. Récupération

Vérifier le retour à l’état attendu, retirer le compte temporaire, contrôler la disponibilité et la télémetrie.

**Preuves attendues :** Capture de nettoyage et agent Active.

## 6. REX

Distinguer tentative et compromission, documenter l’absence de blocage automatique et les limites SIEM.

**Preuves attendues :** Fiche IR-001 et plan d’amélioration.

## Clôture

Clôturer après validation des mesures, contrôle de récupération et documentation des limites. Scénario partiellement éprouvé via IR-001 : réinitialisation préventive sur un compte standard de test ; pas de compromission ni blocage confirmés.
