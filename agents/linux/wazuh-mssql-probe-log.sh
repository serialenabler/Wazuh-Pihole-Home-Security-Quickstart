#!/bin/sh
set -eu

IPTABLES=/usr/sbin/iptables

rule_args="-p tcp --dport 1433 ! -i lo -m limit --limit 12/min --limit-burst 20 -j LOG --log-prefix wazuh-mssql-probe:  --log-level 4"

if $IPTABLES -C INPUT $rule_args 2>/dev/null; then
  exit 0
fi

$IPTABLES -I INPUT 1 $rule_args
