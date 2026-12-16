#!/usr/bin/env bash
# Installation et enrôlement de l'agent Wazuh (dvwa-web, kali-att) – Axe 1 (M1)
# Usage :
#   sudo bash 02_install_wazuh_agent.sh <IP_MANAGER> <GROUPES> [VERSION]
# Exemples :
#   sudo bash 02_install_wazuh_agent.sh 192.168.1.10 linux,dvwa     # sur dvwa-web
#   sudo bash 02_install_wazuh_agent.sh 192.168.1.10 linux          # sur kali-att
# VERSION : <= version du manager (défaut : dernière 4.x du dépôt)
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo "Lancer avec sudo." >&2; exit 1; fi
if [[ $# -lt 2 ]]; then sed -n '2,9p' "$0"; exit 1; fi

MANAGER="$1"; GROUPS_LIST="$2"; VERSION="${3:-}"

echo "[1/5] Test de connectivité"
for p in 1514 1515; do
  timeout 3 bash -c "</dev/tcp/$MANAGER/$p" && echo "  port $p OK" || { echo "  port $p injoignable"; exit 1; }
done

echo "[2/5] Dépôt APT Wazuh"
apt-get install -y curl gnupg apt-transport-https
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
apt-get update -y

echo "[3/5] Installation (groupes : $GROUPS_LIST)"
PKG="wazuh-agent"; [[ -n "$VERSION" ]] && PKG="wazuh-agent=${VERSION}-1"
WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_GROUP="$GROUPS_LIST" WAZUH_AGENT_NAME="$(hostname)" apt-get install -y "$PKG"
# Empêcher une mise à jour automatique plus récente que le manager
apt-mark hold wazuh-agent

echo "[4/5] Démarrage"
systemctl daemon-reload
systemctl enable wazuh-agent
systemctl restart wazuh-agent
sleep 10

echo "[4b] Exclusion Auditd de l'agent (wazuh-syscheckd relit /etc/shadow à chaque scan FIM)"
if command -v augenrules >/dev/null 2>&1 && [[ -x /var/ossec/bin/wazuh-syscheckd ]]; then
  cat > /etc/audit/rules.d/00-minisoc-wazuh.rules <<'RULES'
## Généré par 02_install_wazuh_agent.sh : bruit de l'agent Wazuh exclu de l'audit
-a never,exit -F arch=b64 -F exe=/var/ossec/bin/wazuh-syscheckd
-a never,exit -F arch=b64 -F exe=/var/ossec/bin/wazuh-modulesd
RULES
  augenrules --load >/dev/null 2>&1 || true
  echo "  règles chargées : $(auditctl -l | wc -l)"
else
  echo "  Auditd absent : étape ignorée"
fi

echo "[5/5] Vérification"
systemctl is-active wazuh-agent
# L'enrôlement puis la connexion peuvent prendre jusqu'à une minute
for _ in $(seq 1 18); do
  grep -q "Connected to the server" /var/ossec/logs/ossec.log && break
  sleep 5
done
if grep -q "Connected to the server" /var/ossec/logs/ossec.log; then
  echo "  OK : agent connecté au manager $MANAGER"
else
  echo "  ATTENTION : pas encore connecté. Voir /var/ossec/logs/ossec.log" >&2
fi
grep -E "Connected to the server|ERROR" /var/ossec/logs/ossec.log | tail -n 5 || true
echo "Capture : axe1_agent_$(hostname)_$(date +%Y%m%d).png"
