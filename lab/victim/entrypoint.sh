#!/bin/sh
# Start the victim's services and the Wazuh agent, then follow the agent log.
set -eu

: "${VICTIM_PASSWORD:?VICTIM_PASSWORD is required}"
echo "lab:${VICTIM_PASSWORD}" | chpasswd

mkdir -p /run/sshd
# rsyslog drops privileges to "syslog", so the file must be writable by that user.
install -o syslog -g adm -m 640 /dev/null /var/log/auth.log

rsyslogd
/usr/sbin/sshd
nginx

# Keep the agent key across container re-creation: otherwise the agent tries to
# enroll again and the manager rejects it as "Duplicate agent name".
KEYS=/var/ossec/etc/client.keys
SAVED_KEYS=/agent-keys/client.keys
if [ -s "$SAVED_KEYS" ]; then
  cp "$SAVED_KEYS" "$KEYS"
  chown root:wazuh "$KEYS"
  chmod 640 "$KEYS"
fi

/var/ossec/bin/wazuh-control start

if [ ! -s "$SAVED_KEYS" ]; then
  (
    for _ in $(seq 1 90); do
      if [ -s "$KEYS" ]; then cp "$KEYS" "$SAVED_KEYS"; break; fi
      sleep 2
    done
  ) &
fi

exec tail -F /var/ossec/logs/ossec.log
