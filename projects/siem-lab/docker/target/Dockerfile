FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y iproute2 iputils-ping nginx openssh-server
CMD ip route add 172.30.10.0/24 via 172.30.20.254; mkdir -p /run/sshd; nginx; exec /usr/sbin/sshd -D
