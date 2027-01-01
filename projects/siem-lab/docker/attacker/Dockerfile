FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y \
    iproute2 \
    iputils-ping \
    nmap \
    hydra \
    openssh-client \
    curl \
    gobuster \
    sshpass \
    && rm -rf /var/lib/apt/lists/*

CMD ip route add 172.30.20.0/24 via 172.30.10.254; exec sleep infinity
