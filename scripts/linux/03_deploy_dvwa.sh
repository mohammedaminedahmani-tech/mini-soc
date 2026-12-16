#!/usr/bin/env bash
# Déploiement de DVWA (Docker) sur la VM dvwa-web – Axe 1 (M1)
# Usage : sudo bash 03_deploy_dvwa.sh
set -euo pipefail

if [[ $EUID -ne 0 ]]; then echo "Lancer avec sudo." >&2; exit 1; fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
COMPOSE_SRC="$SCRIPT_DIR/../../configs/dvwa/docker-compose.yml"

echo "[1/4] Installation de Docker"
if ! command -v docker >/dev/null 2>&1; then
  apt-get update -y
  apt-get install -y docker.io docker-compose-v2 || apt-get install -y docker.io docker-compose-plugin
  systemctl enable --now docker
fi

echo "[2/4] Préparation des dossiers de logs"
mkdir -p /opt/dvwa/logs/apache2
chmod 755 /opt/dvwa /opt/dvwa/logs
cp "$COMPOSE_SRC" /opt/dvwa/docker-compose.yml

echo "[3/4] Démarrage de DVWA"
cd /opt/dvwa
docker compose up -d

echo "[4/4] Vérification"
sleep 8
docker ps --filter name=dvwa
curl -s -o /dev/null -w "HTTP %{http_code} sur /login.php\n" http://127.0.0.1/login.php || true
ls -l /opt/dvwa/logs/apache2/

IP=$(hostname -I | awk '{print $1}')
echo "DVWA : http://$IP/setup.php  (Create / Reset Database, puis admin / password)"
