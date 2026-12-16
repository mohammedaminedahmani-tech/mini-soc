#!/usr/bin/env bash
# Génère des événements de test INOFFENSIFS sur dvwa-web / kali-att (Axe 1 – M1)
# pour prouver la remontée Auditd, auth.log, FIM et Apache dans le SIEM.
# Usage : sudo bash 99_generate_test_events.sh
set -uo pipefail
if [[ $EUID -ne 0 ]]; then echo "Lancer avec sudo." >&2; exit 1; fi
STAMP=$(date +%H%M%S)
U="m1test$STAMP"
echo "Marqueur de ce test : $STAMP"

echo "[1] Création / suppression d'un compte (audit.key identity, user_mgmt ; FIM /etc/passwd)"
useradd -M -s /usr/sbin/nologin "$U"
sleep 2
userdel "$U"

echo "[2] Lecture de /etc/shadow (audit.key identity)"
cat /etc/shadow > /dev/null

echo "[3] Entrée cron créée puis supprimée (audit.key cron ; FIM /etc/cron.d)"
echo "# test M1 $STAMP" > "/etc/cron.d/m1test$STAMP"
sleep 2
rm -f "/etc/cron.d/m1test$STAMP"

echo "[4] Outils réseau suivis (audit.key susp_tool / susp_dns)"
curl -s -o /dev/null "http://example.com/?m1=$STAMP" || true
command -v dig >/dev/null && dig +short "m1-test-$STAMP.example.com" >/dev/null || true

echo "[5] Échecs sudo (auth.log) pour un utilisateur non privilégié"
id nobody >/dev/null 2>&1 && su -s /bin/bash nobody -c "echo x | sudo -S -k true" 2>/dev/null || true

if [[ -d /opt/dvwa/logs/apache2 ]]; then
  echo "[6] Requêtes web suspectes vers DVWA (Apache access.log)"
  curl -s -o /dev/null "http://127.0.0.1/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit&m1=$STAMP"
  curl -s -o /dev/null "http://127.0.0.1/../../etc/passwd"
  for i in 1 2 3 4 5; do curl -s -o /dev/null "http://127.0.0.1/m1-inexistant-$STAMP-$i.php"; done
fi

echo
echo "Vérification locale :"
ausearch --input-logs -k identity -ts recent -i 2>/dev/null | grep -c "type=" | xargs echo "  événements identity récents :"
echo "Dans le dashboard : agent.name:$(hostname) and (data.audit.key:* or rule.groups:web)"
echo "Capture : axe1_preuve_$(hostname)_$(date +%Y%m%d).png"
