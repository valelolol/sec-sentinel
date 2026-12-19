# Lab target: sshd + nginx + rsyslog, deliberately weak demo credentials.
# This image exists ONLY to generate realistic auth.log / nginx access.log
# traffic for the sec-sentinel attack replay. Do not reuse it anywhere.
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssh-server \
      nginx \
      rsyslog \
      sudo \
      curl \
      procps \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Lab-only demo user with a weak password (intentional, this is an attack lab).
RUN useradd -m -s /bin/bash demo \
 && echo 'demo:demo123' | chpasswd \
 && echo 'demo ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/demo \
 && chmod 0440 /etc/sudoers.d/demo

RUN mkdir -p /var/run/sshd /var/log \
 && echo '<h1>sec-sentinel lab target</h1>' > /var/www/html/index.html

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 22 80

ENTRYPOINT ["/entrypoint.sh"]