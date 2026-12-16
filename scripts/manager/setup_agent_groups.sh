#!/usr/bin/env bash
# À lancer sur soc-wazuh (manager), AVANT l'enrôlement des agents – Axe 1 (M1)
# Crée les groupes d'agents, déploie les configurations centralisées et les règles
# de filtrage du bruit, puis redémarre le manager.
# Usage, depuis la racine du dépôt : sudo bash scripts/manager/setup_agent_groups.sh
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo "Lancer avec sudo." >&2; exit 1; fi

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
OSSEC=/var/ossec

echo "[1/4] Création des groupes"
for g in windows linux dvwa; do
  if ! grep -qw "$g" <<< "$("$OSSEC/bin/agent_groups" -l 2>/dev/null)"; then
    "$OSSEC/bin/agent_groups" -a -g "$g" -q
    echo "  groupe $g créé"
  else
    echo "  groupe $g existe déjà"
  fi
done

echo "[2/4] Déploiement des agent.conf"
for g in windows linux dvwa; do
  install -o wazuh -g wazuh -m 660 "$REPO/configs/wazuh/shared/$g/agent.conf" "$OSSEC/etc/shared/$g/agent.conf"
  "$OSSEC/bin/verify-agent-conf" -f "$OSSEC/etc/shared/$g/agent.conf"
done

echo "[3/4] Règles de filtrage du bruit (politique de journalisation)"
if [[ -f "$REPO/rules/m1_filtrage_bruit.xml" ]]; then
  install -o wazuh -g wazuh -m 660 "$REPO/rules/m1_filtrage_bruit.xml" "$OSSEC/etc/rules/m1_filtrage_bruit.xml"
  echo "  m1_filtrage_bruit.xml installé"
else
  echo "  (rules/m1_filtrage_bruit.xml absent, étape ignorée)"
fi

echo "[4/4] Redémarrage du manager"
systemctl restart wazuh-manager
sleep 5
systemctl is-active wazuh-manager
"$OSSEC/bin/agent_groups" -l
echo "OK. Ouvrir 1514/1515 si ufw est actif : ufw allow 1514/tcp && ufw allow 1515/tcp"
