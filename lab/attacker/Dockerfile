# Lab attacker: sshpass + curl to generate brute force and traversal traffic
# against the target container. Runs once, then exits.
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      sshpass \
      openssh-client \
      curl \
      bash \
 && rm -rf /var/lib/apt/lists/*

COPY replay.sh /replay.sh
RUN chmod +x /replay.sh

CMD ["/replay.sh"]