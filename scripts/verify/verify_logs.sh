#!/usr/bin/env bash
# Vérification de bout en bout de la collecte, à lancer sur soc-wazuh – Axe 1 (M1)
#   1. état des agents   2. dernier événement reçu par agent   3. volume indexé par agent et par source
# Usage : sudo bash scripts/verify/verify_logs.sh
# Le mot de passe de l'indexer (utilisateur admin) est demandé, jamais stocké.
set -uo pipefail
if [[ $EUID -ne 0 ]]; then echo "Lancer avec sudo." >&2; exit 1; fi
OSSEC=/var/ossec
INDEXER="${INDEXER:-https://127.0.0.1:9200}"

line() { printf '%*s\n' 70 '' | tr ' ' '-'; }

line; echo "1) Agents enregistrés et état"; line
"$OSSEC/bin/agent_control" -l

line; echo "2) Groupes et synchronisation de la configuration"; line
for id in $("$OSSEC/bin/agent_control" -l | awk -F'[ ,]+' '/ID:/ && $3!="000" {print $3}'); do
  "$OSSEC/bin/agent_groups" -s -i "$id" 2>/dev/null | tail -n 1
done

line; echo "3) Dernier événement reçu par agent (archives.json ou alerts.json)"; line
SRC=$OSSEC/logs/archives/archives.json
[[ -s $SRC ]] || SRC=$OSSEC/logs/alerts/alerts.json
echo "Fichier analysé : $SRC"
tail -n 20000 "$SRC" | python3 -c '
import json, sys
last = {}
for l in sys.stdin:
    try: a = json.loads(l)
    except ValueError: continue
    ag = a.get("agent", {}).get("name", "?")
    src = a.get("location", "?")
    last[(ag, src)] = a.get("timestamp", "?")
for (ag, src), ts in sorted(last.items()):
    print(f"  {ag:<14} {src:<55} {ts}")
'

line; echo "4) Volume indexé sur 24 h par agent et par source (wazuh-*)"; line
read -r -s -p "Mot de passe de l'utilisateur admin de l'indexer : " PW; echo
QUERY='{"size":0,"query":{"range":{"timestamp":{"gte":"now-24h"}}},
 "aggs":{"agents":{"terms":{"field":"agent.name","size":10},
   "aggs":{"sources":{"terms":{"field":"location","size":10}}}}}}'
for idx in "wazuh-alerts-*" "wazuh-archives-*"; do
  echo "Index $idx :"
  curl -sk --max-time 15 -u "admin:$PW" -H 'Content-Type: application/json' "$INDEXER/$idx/_search" -d "$QUERY" | python3 -c '
import json, sys
raw = sys.stdin.read()
try:
    r = json.loads(raw)
except ValueError:
    print("   (indexer injoignable ou mot de passe incorrect :", (raw.strip() or "aucune réponse")[:80], ")"); sys.exit()
if "error" in r:
    e = r["error"]; print("   (index absent ou erreur :", e.get("type") if isinstance(e, dict) else e, ")"); sys.exit()
for b in r["aggregations"]["agents"]["buckets"]:
    print("   %-14s %7d documents" % (b["key"], b["doc_count"]))
    for s in b["sources"]["buckets"]:
        print("       - %-52s %6d" % (s["key"], s["doc_count"]))
'
done
unset PW
line
echo "Capture : axe1_verification_collecte_$(date +%Y%m%d).png"
