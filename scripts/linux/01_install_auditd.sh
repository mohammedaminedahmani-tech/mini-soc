#!/usr/bin/env bash
# Installation d'Auditd et des règles du mini-SOC (dvwa-web, kali-att) – Axe 1 (M1)
# Usage, depuis la racine du dépôt : sudo bash scripts/linux/01_install_auditd.sh
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo "Lancer avec sudo." >&2; exit 1; fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RULES_SRC="$SCRIPT_DIR/../../configs/auditd/minisoc.rules"

echo "[1/4] Installation des paquets"
apt-get update -y
apt-get install -y auditd audispd-plugins || apt-get install -y auditd

echo "[2/4] Format des logs (ENRICHED : uid/gid traduits en noms)"
sed -i 's/^log_format.*/log_format = ENRICHED/' /etc/audit/auditd.conf
sed -i 's/^max_log_file .*/max_log_file = 50/' /etc/audit/auditd.conf

echo "[3/4] Déploiement des règles"
# Sauvegarde puis désactivation des règles par défaut pour éviter les doublons
mkdir -p /etc/audit/rules.d/backup
for f in /etc/audit/rules.d/*.rules; do
  [[ -e "$f" && "$(basename "$f")" != "minisoc.rules" ]] && mv "$f" /etc/audit/rules.d/backup/
done
cp "$RULES_SRC" /etc/audit/rules.d/minisoc.rules
chmod 640 /etc/audit/rules.d/minisoc.rules
augenrules --load

echo "[4/4] Activation et vérification"
systemctl enable auditd
systemctl restart auditd 2>/dev/null || service auditd restart
sleep 2
auditctl -s | grep -E 'enabled|backlog|lost'
echo "Nombre de règles chargées : $(auditctl -l | wc -l)"
auditctl -l | head -n 15
echo
echo "Test : touch /etc/passwd puis ausearch --input-logs -k identity -ts recent"
touch /etc/passwd
sleep 1
ausearch --input-logs -k identity -ts recent -i | tail -n 5 || true
echo "Capture : axe1_auditd_regles_$(date +%Y%m%d).png"
