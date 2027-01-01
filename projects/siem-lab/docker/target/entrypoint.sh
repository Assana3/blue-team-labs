#!/bin/bash
set -e

# 1. Démarrer rsyslog en arrière-plan (capture les logs sshd → /var/log/auth.log)
rsyslogd -n &
sleep 2

# 2. Ajouter la route vers attack_net
ip route add 172.30.10.0/24 via 172.30.20.254 2>/dev/null || true

# 3. Créer le répertoire runtime pour sshd
mkdir -p /run/sshd

# 4. Démarrer nginx en arrière-plan
nginx

# 5. Démarrer l'agent Wazuh
/var/ossec/bin/wazuh-control start

# 6. Lancer sshd en foreground (processus principal du conteneur)
exec /usr/sbin/sshd -D
