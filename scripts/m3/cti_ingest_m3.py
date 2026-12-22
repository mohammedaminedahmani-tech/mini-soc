#!/usr/bin/env python3
"""
Script d'ingestion automatique CTI (AbuseIPDB & AlienVault OTX) vers listes CDB Wazuh
Axe 3 - Threat Intelligence (Ismail / M3)
"""
import os
import subprocess
import requests

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "VOTRE_CLE_API_ABUSEIPDB")
OTX_KEY = os.getenv("OTX_API_KEY", "VOTRE_CLE_API_OTX")

CDB_IPS_FILE = "/var/ossec/etc/lists/cti-ips"
CDB_DOMAINS_FILE = "/var/ossec/etc/lists/cti-domains"

# IoC de démonstration du laboratoire (IP Kali + domaine C2 simulé)
LAB_IOC_IPS = {
    "100.66.113.71": "kali-attacker-lab",
}
LAB_IOC_DOMAINS = {
    "exfil-lab.test": "c2-exfil-lab",
}


def fetch_abuseipdb(limit=100, min_confidence=90):
    url = "https://api.abuseipdb.com/api/v2/blacklist"
    headers = {"Accept": "application/json", "Key": ABUSEIPDB_KEY}
    params = {"confidenceMinimum": min_confidence, "limit": limit}
    resp = requests.get(url, headers=headers, params=params, timeout=20)
    resp.raise_for_status()
    return {item["ipAddress"]: f"abuseipdb-score-{item['abuseConfidenceScore']}" for item in resp.json().get("data", [])}


def fetch_otx_pulses(limit=10):
    url = "https://otx.alienvault.com/api/v1/pulses/subscribed"
    headers = {"X-OTX-API-KEY": OTX_KEY}
    resp = requests.get(url, headers=headers, params={"limit": limit}, timeout=20)
    resp.raise_for_status()
    ips, domains = {}, {}
    for pulse in resp.json().get("results", []):
        for ind in pulse.get("indicators", []):
            itype, val = ind.get("type"), ind.get("indicator", "").strip().lower()
            if itype == "IPv4" and val:
                ips[val] = "otx-ipv4"
            elif itype in ("domain", "hostname") and val:
                domains[val] = "otx-domain"
    return ips, domains


def write_cdb(filepath, entries):
    with open(filepath, "w", encoding="utf-8") as f:
        for key, desc in sorted(entries.items()):
            f.write(f"{key}:{desc}\n")


def main():
    all_ips = dict(LAB_IOC_IPS)
    all_domains = dict(LAB_IOC_DOMAINS)

    try:
        all_ips.update(fetch_abuseipdb())
    except Exception as e:
        print(f"[WARN] AbuseIPDB indisponible : {e}")

    try:
        otx_ips, otx_domains = fetch_otx_pulses()
        all_ips.update(otx_ips)
        all_domains.update(otx_domains)
    except Exception as e:
        print(f"[WARN] AlienVault OTX indisponible : {e}")

    write_cdb(CDB_IPS_FILE, all_ips)
    write_cdb(CDB_DOMAINS_FILE, all_domains)

    # Compilation des listes CDB pour Wazuh
    subprocess.run(["/var/ossec/bin/wazuh-makelists"], check=False)
    print(f"[OK] {len(all_ips)} IPs et {len(all_domains)} domaines exportes vers Wazuh CDB.")


if __name__ == "__main__":
    main()
