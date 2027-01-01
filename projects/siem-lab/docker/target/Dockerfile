FROM debian:bookworm-slim

# Installation des paquets de base + rsyslog + nginx + openssh-server
RUN apt-get update && apt-get install -y \
    iproute2 \
    iputils-ping \
    nginx \
    openssh-server \
    gnupg \
    curl \
    lsb-release \
    rsyslog \
    && rm -rf /var/lib/apt/lists/*

# Installation de l'agent Wazuh 4.14.7
RUN curl -sO https://packages.wazuh.com/key/GPG-KEY-WAZUH && \
    gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import GPG-KEY-WAZUH && \
    chmod 644 /usr/share/keyrings/wazuh.gpg && \
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | tee /etc/apt/sources.list.d/wazuh.list && \
    apt-get update && apt-get install -y wazuh-agent=4.14.7-1 && \
    rm -rf /var/lib/apt/lists/*

# Configuration Wazuh : pointer vers le manager + désactiver l'auto-enrollment
RUN sed -i 's/MANAGER_IP/wazuh.manager/' /var/ossec/etc/ossec.conf
RUN sed -i 's|</client>|  <enrollment>\n    <enabled>no</enabled>\n  </enrollment>\n</client>|' /var/ossec/etc/ossec.conf

# Ajout du <localfile> pour surveiller /var/log/auth.log (logs SSH)
RUN echo '<ossec_config>\n  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/auth.log</location>\n  </localfile>\n</ossec_config>' >> /var/ossec/etc/ossec.conf

# Configuration rsyslog adaptée aux conteneurs : désactiver imklog (inaccessible dans Docker)
RUN sed -i 's/^$ModLoad imklog/#$ModLoad imklog/' /etc/rsyslog.conf

# Création d'une règle rsyslog dédiée aux logs d'authentification
RUN echo 'auth,authpriv.*    /var/log/auth.log;RSYSLOG_TraditionalFileFormat' > /etc/rsyslog.d/10-auth.conf

# Copie du script entrypoint
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# Le script entrypoint gère le démarrage de tous les services
ENTRYPOINT ["/entrypoint.sh"]
