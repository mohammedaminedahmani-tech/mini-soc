#!/usr/bin/env python3
"""
Normalisation des alertes Wazuh vers ECS (Elastic Common Schema) – Axe 1 (M1).

Wazuh produit déjà du JSON structuré (alerts.json / archives.json), mais avec des noms
de champs propres à chaque source : data.win.eventdata.ipAddress (Windows),
data.srcip (Apache), data.audit.* (Auditd)... Ce script les ramène à un schéma
commun ECS (source.ip, user.name, process.command_line...), ce qui permet :
  - d'écrire une requête unique quelle que soit la source (ex. source.ip:1.2.3.4) ;
  - de fournir à M3 (CTI) des champs stables pour le matching d'IoC
    (source.ip, destination.ip, dns.question.name, process.hash.sha256, url.original) ;
  - d'exporter les preuves pour la forensique (M4) dans un format standard.

Usage :
  python3 wazuh_to_ecs.py /var/ossec/logs/alerts/alerts.json > alerts_ecs.ndjson
  tail -F /var/ossec/logs/alerts/alerts.json | python3 wazuh_to_ecs.py -   # temps réel
  python3 wazuh_to_ecs.py samples/alerts_sample.json --pretty               # démonstration
Aucune dépendance externe (bibliothèque standard uniquement).
"""
import argparse
import json
import sys

ECS_VERSION = "8.11.0"

# Event ID Windows -> (event.category, event.action, event.outcome)
WIN_EVENTS = {
    # Sécurité
    "4624": ("authentication", "logon-success", "success"),
    "4625": ("authentication", "logon-failed", "failure"),
    "4647": ("authentication", "logoff", "success"),
    "4648": ("authentication", "explicit-credentials-logon", "success"),
    "4672": ("iam", "special-privileges-assigned", "success"),
    "4688": ("process", "process-created", "success"),
    "4697": ("configuration", "service-installed", "success"),
    "4698": ("configuration", "scheduled-task-created", "success"),
    "4702": ("configuration", "scheduled-task-updated", "success"),
    "4720": ("iam", "user-account-created", "success"),
    "4722": ("iam", "user-account-enabled", "success"),
    "4724": ("iam", "password-reset", "success"),
    "4726": ("iam", "user-account-deleted", "success"),
    "4728": ("iam", "added-to-group", "success"),
    "4732": ("iam", "added-to-group", "success"),
    "4738": ("iam", "user-account-changed", "success"),
    "4740": ("iam", "user-account-locked", "success"),
    "4756": ("iam", "added-to-group", "success"),
    "4776": ("authentication", "credential-validation", None),
    "4719": ("configuration", "audit-policy-changed", "success"),
    "1102": ("configuration", "audit-log-cleared", "success"),
    "5140": ("network", "network-share-accessed", "success"),
    "5145": ("network", "network-share-object-checked", None),
    "7045": ("configuration", "service-installed", "success"),
    "4104": ("process", "powershell-scriptblock", "success"),
}

SYSMON_EVENTS = {
    "1": ("process", "process-created"),
    "2": ("file", "file-creation-time-changed"),
    "3": ("network", "network-connection"),
    "6": ("driver", "driver-loaded"),
    "8": ("process", "create-remote-thread"),
    "10": ("process", "process-access"),
    "11": ("file", "file-created"),
    "12": ("registry", "registry-object-added-or-deleted"),
    "13": ("registry", "registry-value-set"),
    "14": ("registry", "registry-object-renamed"),
    "15": ("file", "file-stream-created"),
    "17": ("process", "pipe-created"),
    "18": ("process", "pipe-connected"),
    "22": ("network", "dns-query"),
    "25": ("process", "process-tampering"),
    "26": ("file", "file-delete-detected"),
}


def get(d, path, default=None):
    """Lecture sûre d'un champ imbriqué : get(alert, 'data.win.eventdata.image')."""
    cur = d
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def put(d, path, value):
    """Écrit value dans d au chemin pointé, sauf si value est vide."""
    if value is None or value == "" or value == "-":
        return
    keys = path.split(".")
    cur = d
    for k in keys[:-1]:
        cur = cur.setdefault(k, {})
    cur[keys[-1]] = value


def to_int(v):
    try:
        return int(str(v), 0) if str(v).startswith("0x") else int(v)
    except (TypeError, ValueError):
        return None


def parse_hashes(s):
    """'MD5=AB..,SHA256=CD..,IMPHASH=EF..' -> {'md5': 'ab..', 'sha256': 'cd..'}"""
    out = {}
    for part in (s or "").split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            k = k.strip().lower()
            if k in ("md5", "sha1", "sha256"):
                out[k] = v.strip().lower()
            elif k == "imphash":
                out["imphash"] = v.strip().lower()
    return out


def normalise_windows(a, ecs):
    sysd = get(a, "data.win.system", {}) or {}
    ev = get(a, "data.win.eventdata", {}) or {}
    eid = str(sysd.get("eventID", ""))
    provider = sysd.get("providerName", "")
    put(ecs, "event.code", eid)
    put(ecs, "event.provider", provider)
    put(ecs, "winlog.channel", sysd.get("channel"))
    put(ecs, "winlog.computer_name", sysd.get("computer"))
    put(ecs, "winlog.record_id", sysd.get("eventRecordID"))

    if "Sysmon" in provider:
        cat, action = SYSMON_EVENTS.get(eid, ("host", "sysmon-event"))
        put(ecs, "event.category", [cat])
        put(ecs, "event.action", action)
        put(ecs, "process.executable", ev.get("image"))
        put(ecs, "process.command_line", ev.get("commandLine"))
        put(ecs, "process.pid", to_int(ev.get("processId")))
        put(ecs, "process.parent.executable", ev.get("parentImage"))
        put(ecs, "process.parent.command_line", ev.get("parentCommandLine"))
        put(ecs, "process.parent.pid", to_int(ev.get("parentProcessId")))
        put(ecs, "process.working_directory", ev.get("currentDirectory"))
        put(ecs, "winlog.event_data.IntegrityLevel", ev.get("integrityLevel"))
        hashes = parse_hashes(ev.get("hashes"))
        if hashes:
            pe = {"imphash": hashes.pop("imphash")} if "imphash" in hashes else None
            put(ecs, "process.hash", hashes or None)
            put(ecs, "process.pe", pe)
        if ev.get("user"):
            dom, _, name = ev["user"].rpartition("\\")
            put(ecs, "user.name", name)
            put(ecs, "user.domain", dom)
        # Réseau
        put(ecs, "source.ip", ev.get("sourceIp"))
        put(ecs, "source.port", to_int(ev.get("sourcePort")))
        put(ecs, "destination.ip", ev.get("destinationIp"))
        put(ecs, "destination.port", to_int(ev.get("destinationPort")))
        put(ecs, "destination.domain", ev.get("destinationHostname"))
        put(ecs, "network.transport", ev.get("protocol"))
        # DNS
        put(ecs, "dns.question.name", ev.get("queryName"))
        put(ecs, "dns.answers_raw", ev.get("queryResults"))
        # Fichiers / registre / pipes
        put(ecs, "file.path", ev.get("targetFilename"))
        put(ecs, "registry.path", ev.get("targetObject"))
        put(ecs, "registry.data.strings", [ev["details"]] if ev.get("details") else None)
        put(ecs, "file.name", ev.get("pipeName"))
        # Accès processus (LSASS)
        put(ecs, "process.target.executable", ev.get("targetImage"))
        put(ecs, "winlog.event_data.GrantedAccess", ev.get("grantedAccess"))
        return

    cat, action, outcome = WIN_EVENTS.get(eid, ("host", "windows-event", None))
    put(ecs, "event.category", [cat])
    put(ecs, "event.action", action)
    put(ecs, "event.outcome", outcome)
    put(ecs, "user.name", ev.get("targetUserName") or ev.get("subjectUserName"))
    put(ecs, "user.domain", ev.get("targetDomainName") or ev.get("subjectDomainName"))
    put(ecs, "user.id", ev.get("targetUserSid") or ev.get("subjectUserSid"))
    if ev.get("subjectUserName") and ev.get("targetUserName"):
        put(ecs, "user.effective.name", ev.get("subjectUserName"))
    put(ecs, "source.ip", ev.get("ipAddress") or ev.get("sourceAddress"))
    put(ecs, "source.port", to_int(ev.get("ipPort")))
    put(ecs, "source.domain", ev.get("workstationName"))
    put(ecs, "winlog.logon.type", ev.get("logonType"))
    put(ecs, "group.name", ev.get("targetUserName") if eid in ("4728", "4732", "4756") else None)
    put(ecs, "process.executable", ev.get("newProcessName") or ev.get("processName"))
    put(ecs, "process.command_line", ev.get("commandLine"))
    put(ecs, "process.parent.executable", ev.get("parentProcessName"))
    put(ecs, "service.name", ev.get("serviceName"))
    put(ecs, "file.path", ev.get("imagePath") or ev.get("serviceFileName") or ev.get("relativeTargetName"))
    put(ecs, "file.directory", ev.get("shareName"))
    put(ecs, "powershell.file.script_block_text", ev.get("scriptBlockText"))
    put(ecs, "winlog.event_data.TaskName", ev.get("taskName"))
    put(ecs, "winlog.event_data.Status", ev.get("status"))


def normalise_audit(a, ecs):
    au = get(a, "data.audit", {}) or {}
    put(ecs, "event.code", au.get("type"))
    put(ecs, "event.provider", "auditd")
    put(ecs, "event.action", au.get("key") or (au.get("type") or "").lower())
    t = au.get("type", "")
    if t in ("EXECVE", "SYSCALL") and au.get("exe"):
        put(ecs, "event.category", ["process"])
    elif t in ("USER_AUTH", "USER_LOGIN", "USER_START", "CRED_ACQ"):
        put(ecs, "event.category", ["authentication"])
    elif au.get("file"):
        put(ecs, "event.category", ["file"])
    else:
        put(ecs, "event.category", ["host"])
    success = au.get("success") or au.get("res")
    if success in ("yes", "success"):
        put(ecs, "event.outcome", "success")
    elif success in ("no", "failed"):
        put(ecs, "event.outcome", "failure")
    put(ecs, "process.executable", au.get("exe"))
    put(ecs, "process.name", au.get("command"))
    put(ecs, "process.pid", to_int(au.get("pid")))
    put(ecs, "process.parent.pid", to_int(au.get("ppid")))
    execve = au.get("execve") or {}
    if execve:
        args = [execve[k] for k in sorted(execve, key=lambda x: to_int(x[1:]) or 0) if k.startswith("a")]
        put(ecs, "process.args", args)
        put(ecs, "process.command_line", " ".join(args))
    put(ecs, "user.id", au.get("uid"))
    put(ecs, "user.audit.id", au.get("auid"))
    put(ecs, "user.effective.id", au.get("euid"))
    put(ecs, "user.name", au.get("acct") or get(a, "data.dstuser"))
    put(ecs, "file.path", get(au, "file.name"))
    put(ecs, "source.ip", au.get("addr") if au.get("addr") not in ("?", None) else None)
    put(ecs, "tags", [au["key"]] if au.get("key") else None)


def normalise_web(a, ecs):
    put(ecs, "event.provider", "apache")
    put(ecs, "event.category", ["web"])
    put(ecs, "source.ip", get(a, "data.srcip"))
    put(ecs, "url.original", get(a, "data.url"))
    put(ecs, "http.request.method", get(a, "data.protocol"))
    status = to_int(get(a, "data.id"))
    put(ecs, "http.response.status_code", status)
    if status is not None:
        put(ecs, "event.outcome", "failure" if status >= 400 else "success")
    full = a.get("full_log", "")
    # User-Agent : dernier champ entre guillemets du format combined
    parts = full.split('"')
    if len(parts) >= 6:
        put(ecs, "user_agent.original", parts[-2])


def normalise_generic(a, ecs):
    put(ecs, "source.ip", get(a, "data.srcip"))
    put(ecs, "source.port", to_int(get(a, "data.srcport")))
    put(ecs, "destination.ip", get(a, "data.dstip"))
    put(ecs, "user.name", get(a, "data.dstuser") or get(a, "data.srcuser"))
    put(ecs, "event.category", ["host"])


def to_ecs(a):
    ecs = {"ecs": {"version": ECS_VERSION}}
    put(ecs, "@timestamp", a.get("timestamp"))
    put(ecs, "event.kind", "alert")
    put(ecs, "event.id", a.get("id"))
    put(ecs, "event.module", "wazuh")
    put(ecs, "event.dataset", (a.get("decoder") or {}).get("name"))
    put(ecs, "event.original", a.get("full_log"))

    rule = a.get("rule") or {}
    lvl = to_int(rule.get("level"))
    put(ecs, "event.severity", lvl)
    put(ecs, "rule.id", rule.get("id"))
    put(ecs, "rule.name", rule.get("description"))
    put(ecs, "rule.ruleset", "wazuh")
    put(ecs, "rule.category", rule.get("groups"))
    mitre = rule.get("mitre") or {}
    if mitre.get("id"):
        put(ecs, "threat.framework", "MITRE ATT&CK")
        put(ecs, "threat.technique.id", mitre.get("id"))
        put(ecs, "threat.technique.name", mitre.get("technique"))
        put(ecs, "threat.tactic.name", mitre.get("tactic"))

    agent = a.get("agent") or {}
    put(ecs, "agent.type", "wazuh")
    put(ecs, "agent.id", agent.get("id"))
    put(ecs, "agent.name", agent.get("name"))
    put(ecs, "host.name", agent.get("name"))
    put(ecs, "host.ip", [agent["ip"]] if agent.get("ip") else None)
    put(ecs, "observer.name", (a.get("manager") or {}).get("name"))
    put(ecs, "log.file.path", a.get("location"))
    put(ecs, "labels", agent.get("labels"))

    decoder = (a.get("decoder") or {}).get("name", "")
    if get(a, "data.win"):
        put(ecs, "host.os.type", "windows")
        normalise_windows(a, ecs)
    elif get(a, "data.audit"):
        put(ecs, "host.os.type", "linux")
        normalise_audit(a, ecs)
    elif decoder in ("web-accesslog", "apache-errorlog") or get(a, "data.url"):
        normalise_web(a, ecs)
    else:
        normalise_generic(a, ecs)

    # Champ d'agrégation « related » : utile pour le matching CTI (M3)
    related_ip = sorted({ip for ip in (get(ecs, "source.ip"), get(ecs, "destination.ip")) if ip})
    put(ecs, "related.ip", related_ip or None)
    hashes = get(ecs, "process.hash") or {}
    put(ecs, "related.hash", sorted(hashes.values()) or None)
    put(ecs, "related.user", [get(ecs, "user.name")] if get(ecs, "user.name") else None)
    hosts = sorted({h for h in (get(ecs, "dns.question.name"), get(ecs, "destination.domain")) if h})
    put(ecs, "related.hosts", hosts or None)
    return ecs


def main():
    ap = argparse.ArgumentParser(description="Wazuh alerts.json -> ECS NDJSON")
    ap.add_argument("input", help="fichier alerts.json / archives.json, ou - pour stdin")
    ap.add_argument("--pretty", action="store_true", help="JSON indenté (lecture humaine)")
    args = ap.parse_args()

    src = sys.stdin if args.input == "-" else open(args.input, encoding="utf-8")
    ok = errors = 0
    with src:
        for line in src:
            line = line.strip()
            if not line:
                continue
            try:
                ecs = to_ecs(json.loads(line))
            except (json.JSONDecodeError, AttributeError) as e:
                errors += 1
                print(f"[ignoré] ligne invalide : {e}", file=sys.stderr)
                continue
            ok += 1
            print(json.dumps(ecs, ensure_ascii=False, indent=2 if args.pretty else None), flush=True)
    print(f"[wazuh_to_ecs] {ok} événement(s) normalisé(s), {errors} ignoré(s)", file=sys.stderr)


if __name__ == "__main__":
    main()
