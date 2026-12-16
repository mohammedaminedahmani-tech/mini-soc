#!/usr/bin/env bash
# À lancer sur soc-wazuh, EN ACCORD AVEC M2 – Axe 1 (M1)
# Active l'archivage de TOUS les événements normalisés (pas seulement les alertes)
# dans l'index wazuh-archives-*, pour prouver la remontée des logs et pour la forensique.
#   - ossec.conf : <logall_json>yes</logall_json>  -> /var/ossec/logs/archives/archives.json
#   - filebeat   : archives.enabled: true          -> index wazuh-archives-4.x-AAAA.MM.JJ
# Le volume reste raisonnable car le filtrage est fait à la source (politique de journalisation).
# Dans le dashboard : Dashboard Management > Index patterns > créer "wazuh-archives-*" (champ timestamp).
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo "Lancer avec sudo." >&2; exit 1; fi

CONF=/var/ossec/etc/ossec.conf
FB=/etc/filebeat/filebeat.yml
cp "$CONF" "$CONF.bak.$(date +%s)"
cp "$FB" "$FB.bak.$(date +%s)"

echo "[1/3] logall_json"
if grep -q "<logall_json>" "$CONF"; then
  sed -i 's#<logall_json>no</logall_json>#<logall_json>yes</logall_json>#' "$CONF"
else
  sed -i '0,/<global>/s#<global>#<global>\n    <logall_json>yes</logall_json>#' "$CONF"
fi
grep -n "logall_json" "$CONF"

echo "[2/3] Filebeat archives"
# Dans le bloc "archives:" du module wazuh, passer enabled de false à true
sed -i '/archives:/{n;s/enabled: false/enabled: true/}' "$FB"
grep -n -A1 "archives:" "$FB"

echo "[3/3] Redémarrages"
systemctl restart wazuh-manager
systemctl restart filebeat
filebeat test output || true
echo "Vérifier : tail -n 3 /var/ossec/logs/archives/archives.json"
