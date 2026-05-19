#!/bin/sh
set -eu

MANAGER_NAME="${1:-wazuh.example.com}"
OSSEC_CONF="/Library/Ossec/etc/ossec.conf"
BACKUP="${OSSEC_CONF}.bak.$(date -u +%Y%m%d%H%M%S)"
export WAZUH_MANAGER_NAME="$MANAGER_NAME"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo: sudo $0 ${MANAGER_NAME}" >&2
  exit 1
fi

if [ ! -f "$OSSEC_CONF" ]; then
  echo "Missing Wazuh agent config: $OSSEC_CONF" >&2
  exit 1
fi

cp "$OSSEC_CONF" "$BACKUP"

/usr/bin/perl -0pi -e '
  my $manager = $ENV{"WAZUH_MANAGER_NAME"};
  my $changed = s#(<client\b(?:(?!</client>).)*?<server\b(?:(?!</server>).)*?<address>)[^<]+(</address>)#$1$manager$2#s;
  if (!$changed) {
    die "Could not find <client><server><address> in ossec.conf\n";
  }
' "$OSSEC_CONF"

if command -v /Library/Ossec/bin/wazuh-control >/dev/null 2>&1; then
  /Library/Ossec/bin/wazuh-control restart
else
  launchctl kickstart -k system/com.wazuh.agent 2>/dev/null || true
fi

echo "Updated Wazuh manager address to ${MANAGER_NAME}"
echo "Backup saved at ${BACKUP}"
