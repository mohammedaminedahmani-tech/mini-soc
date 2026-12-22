# Publier les livrables M4 depuis son PC Windows

Le pack ne modifie pas les fichiers existants des autres membres. Les nouveaux fichiers sont rangés dans quatre sous-dossiers `m4`.

1. Télécharger et extraire le ZIP avec l'Explorateur Windows. Conserver l'archive forensic brute et les captures originales hors du dépôt.
2. Ouvrir PowerShell ou Git Bash dans un dossier de travail. Si le dépôt n'est pas déjà cloné :

   ```sh
   git clone https://github.com/mohammedaminedahmani-tech/mini-soc.git
   cd mini-soc
   ```

   Si le dépôt existe déjà localement, ouvrir ce dossier et vérifier que le travail en cours des autres membres n'est pas mélangé à ces fichiers (`git status`). Se coordonner avec l'équipe avant toute mise à jour de la branche de base.
3. Créer une branche de contribution depuis la branche de base à jour :

   ```sh
   git switch -c axe4-incident-response
   ```
4. Copier les quatre sous-dossiers `m4` du ZIP dans les répertoires correspondants du dépôt : `docs`, `scripts`, `rapport`, `ppt`. Ne pas remplacer les fichiers existants ; si un dossier M4 existe, comparer son contenu avant tout écrasement.
5. Vérifier et préparer uniquement les nouveaux fichiers :

   ```sh
   git status --short
   git add docs/m4 scripts/m4 rapport/m4 ppt/m4
   git diff --cached --stat
   ```

   Relire les fichiers et les captures avant publication ; ne pas envoyer de journaux bruts, clés API, mots de passe, tokens ou archives de preuves originales.
6. Après vérification :

   ```sh
   git commit -m "Ajout des livrables de l'axe 4"
   git push -u origin axe4-incident-response
   ```
7. Sur GitHub, ouvrir une Pull Request vers la branche de base de l'équipe. Demander une relecture avant fusion. Si l'accès en écriture manque, demander au propriétaire une invitation ou utiliser un fork selon les consignes de l'équipe.

Ne jamais transmettre un token GitHub dans une conversation. La publication s'effectue exclusivement depuis le PC de M4.
