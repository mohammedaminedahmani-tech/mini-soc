# Installation du réseau et des VM (Axe 1 – M1)

Ordre conseillé : **réseau → VM → (M2 installe Wazuh) → Sysmon/Auditd → agents**.
Faire un **snapshot de chaque VM** avant chaque grande étape (nommer : `00-os-propre`,
`01-sysmon-auditd`, `02-agent-wazuh`...).

## 1. Choix du réseau

### Option A – Réseau en pont (même Wi-Fi, le plus simple)
1. VirtualBox : *Configuration de la VM → Réseau → Carte 1 → Mode d'accès : Accès par pont*,
   choisir la carte Wi-Fi de l'hôte. (VMware : *Bridged*.)
2. Chaque VM reçoit une IP de la box. Réserver l'IP (bail DHCP fixe) ou mettre une IP statique.
3. Test : depuis chaque VM, `ping <IP soc-wazuh>`.

> Limite : certains Wi-Fi (école, partage de connexion) isolent les clients. Dans ce cas, option B.

### Option B – Tailscale (fonctionne même sur des réseaux différents)
1. Créer un compte Tailscale (un seul compte pour l'équipe, ou partage du « tailnet »).
2. Installer Tailscale **dans chaque VM** :
   - Linux : `curl -fsSL https://tailscale.com/install.sh | sh` puis `sudo tailscale up`
   - Windows : installeur officiel depuis tailscale.com, puis connexion.
3. Relever les IP `100.x.y.z` (`tailscale ip -4`) et les reporter dans `docs/architecture.md`.
4. Utiliser l'IP Tailscale de `soc-wazuh` comme `WAZUH_MANAGER`.

### Option C – Une seule machine (secours)
Réseau interne / « réseau privé hôte » VirtualBox (ex. `192.168.56.0/24`),
VM Wazuh 3 Go, Windows 2 Go, Kali sans interface 1 Go.

## 2. Création des VM

| VM | Image | vCPU | RAM | Disque | Remarques |
|----|-------|------|-----|--------|-----------|
| win-cible | Windows 10/11 Entreprise (évaluation 90 j) | 2 | 2 Go | 40 Go | Nommer l'ordinateur `WIN-CIBLE`, créer un compte admin local + un compte utilisateur standard |
| dvwa-web | Ubuntu Server 22.04/24.04 | 1 | 1 Go | 15 Go | Installer Docker (script `scripts/linux/03_deploy_dvwa.sh`) |
| kali-att | Kali Linux (image VM, sans GUI) | 1 | 1,5 Go | 20 Go | `sudo systemctl set-default multi-user.target` pour couper l'interface |
| soc-wazuh | Ubuntu Server 22.04/24.04 | 2 | 4 Go | 50 Go | Installée par M2 (assistant `wazuh-install.sh -a`) |

Après installation de chaque OS :
- mettre à jour (`sudo apt update && sudo apt -y upgrade` / Windows Update) ;
- **synchroniser l'heure** (NTP) : indispensable pour la corrélation et la chronologie ;
  - Linux : `timedatectl set-ntp true`, fuseau `sudo timedatectl set-timezone Africa/Algiers` (adapter) ;
  - Windows : `w32tm /resync`.
- noter IP, nom d'hôte, comptes dans le tableau d'inventaire.

## 3. Pare-feu

- `soc-wazuh` (M2) : ouvrir 1514/TCP, 1515/TCP, 443/TCP
  (`sudo ufw allow 1514/tcp && sudo ufw allow 1515/tcp && sudo ufw allow 443/tcp`).
- `win-cible` : autoriser le ping et SMB entrant depuis Kali (nécessaire aux tests PsExec de M3) :
  `Enable-NetFirewallRule -DisplayGroup "Partage de fichiers et d'imprimantes"`
  (nom anglais : `"File and Printer Sharing"`).

## 4. DVWA (serveur web vulnérable)

Sur `dvwa-web` : `sudo bash scripts/linux/03_deploy_dvwa.sh`
- DVWA écoute sur le port 80 ; logs Apache écrits dans `/opt/dvwa/logs/apache2/` sur l'hôte,
  pour être lus par l'agent Wazuh.
- Première connexion : `http://<IP dvwa-web>/setup.php` → *Create / Reset Database*,
  puis login `admin` / `password`, niveau de sécurité *Low* pour la démo.
- ⚠ DVWA est volontairement vulnérable : **ne jamais l'exposer sur Internet**
  (pas de redirection de port sur la box).

## 5. Contrôle de fin d'étape

- [ ] Les 4 VM se pinguent mutuellement (au moins vers `soc-wazuh`).
- [ ] L'heure est identique sur toutes les VM (écart < 1 s).
- [ ] DVWA répond depuis Kali : `curl -I http://<IP dvwa-web>/login.php`.
- [ ] Snapshot `00-os-propre` pris sur chaque VM.
- [ ] Captures : `axe1_reseau_ping_<date>.png`, `axe1_dvwa_login_<date>.png`.
