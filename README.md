# Wazuh Home Network Security Alerts

Reference scripts and Wazuh snippets for turning a home Wazuh deployment into a practical network alerting system.

This repo focuses on a few high-signal detections:

- Large outbound transfers from Windows/Linux hosts, with process and destination context.
- Inbound TCP/1433 probes as a simple port-scan tripwire when MSSQL is not expected.
- Pi-hole DNS alerts for known malicious domains.
- Windows Defender high-severity alert forwarding.
- Cleaner high-severity email formatting with IP/domain defanging and basic enrichment.

The files are reference material, not a drop-in managed product. Read each script before running it, change rule IDs if needed, and test in a lab or low-risk host first.
Example hostnames, email addresses, IP addresses, and MAC addresses use documentation placeholders. Replace them with values from your own environment before running the scripts.

## Layout

```text
agents/
  linux/
    upload-watch.sh
    wazuh-mssql-probe-log.sh
    wazuh-mssql-probe-listener.py
  macos/
    configure-mac-wazuh-dns.sh
  windows/
    configure-windows-wazuh-dns.ps1
    install-windows-upload-watch.ps1
manager/
  decoders/local_decoder.xml
  examples/agent.conf
  examples/ossec-manager-snippets.xml
  examples/wazuh-network-device-aliases.example
  integrations/custom-high-email.py
  lists/malicious-domains.example
  rules/local_rules.xml
docs/
  install-notes.md
```

## Quick Start

1. Merge `manager/rules/local_rules.xml` into `/var/ossec/etc/rules/local_rules.xml`.
2. Merge `manager/decoders/local_decoder.xml` into `/var/ossec/etc/decoders/local_decoder.xml`.
3. Copy `manager/integrations/custom-high-email.py` to `/var/ossec/integrations/custom-high-email` and make it executable.
4. Merge the relevant snippets from `manager/examples/ossec-manager-snippets.xml` into `/var/ossec/etc/ossec.conf`.
5. Merge `manager/examples/agent.conf` into `/var/ossec/etc/shared/default/agent.conf`.
6. Restart Wazuh manager and enrolled agents after config changes.
7. On Windows hosts, run `agents/windows/install-windows-upload-watch.ps1` from elevated PowerShell.

## Notes

- The Windows upload watcher uses a scheduled task rather than Wazuh remote commands, because remote commands are often disabled on agents.
- The upload threshold is 1 GiB in a 30 minute rolling window.
- The Windows script samples TCP connections while it runs and appends DNS cache names when available.
- The email integration defangs domains/IPs in outgoing email.
- The MSSQL probe rule is useful only if TCP/1433 should not be reachable on your network.

## Testing

Windows upload test:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\agents\windows\install-windows-upload-watch.ps1 -SendTestAlert
```

Linux upload watcher test run:

```sh
sudo ./agents/linux/upload-watch.sh --threshold-bytes 1073741824 --state-file /var/ossec/queue/upload-watch.state
```

MSSQL probe test from another host:

```sh
nc -vz 192.0.2.10 1433
```

Use only systems you own or have permission to test.
