# Lab victim: sshd + nginx + Wazuh agent 4.14.11. Deliberately weak SSH password
# auth so brute-force scenarios produce real alerts. Never expose outside the lab.
FROM ubuntu:24.04

ARG WAZUH_VERSION=4.14.11-1
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssh-server nginx rsyslog iptables curl gnupg ca-certificates \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
      | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import \
 && chmod 644 /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
      > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update \
 && WAZUH_MANAGER="wazuh.manager" WAZUH_AGENT_NAME="victim" \
      apt-get install -y --no-install-recommends wazuh-agent=${WAZUH_VERSION} \
 && rm -rf /var/lib/apt/lists/*

# rsyslog cannot read the kernel log inside a container.
RUN sed -i '/imklog/s/^/#/' /etc/rsyslog.conf \
 && useradd --create-home --shell /bin/bash lab \
 && printf 'PasswordAuthentication yes\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/lab.conf

COPY agent-localfiles.xml /tmp/agent-localfiles.xml
RUN cat /tmp/agent-localfiles.xml >> /var/ossec/etc/ossec.conf && rm /tmp/agent-localfiles.xml

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 22 80
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
