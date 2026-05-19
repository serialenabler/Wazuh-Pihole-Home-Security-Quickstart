# Install Notes

These notes assume a single Wazuh manager and several Wazuh agents on a home LAN.

## Manager Rules And Decoders

Back up existing files first:

```sh
sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak
sudo cp /var/ossec/etc/decoders/local_decoder.xml /var/ossec/etc/decoders/local_decoder.xml.bak
```

Merge:

- `manager/rules/local_rules.xml` into `/var/ossec/etc/rules/local_rules.xml`
- `manager/decoders/local_decoder.xml` into `/var/ossec/etc/decoders/local_decoder.xml`

Validate and restart:

```sh
sudo /var/ossec/bin/wazuh-logtest
sudo systemctl restart wazuh-manager
```

## Custom Email Integration

Copy the integration and set ownership/permissions:

```sh
sudo install -o root -g wazuh -m 0750 manager/integrations/custom-high-email.py /var/ossec/integrations/custom-high-email
```

Add an integration block to `/var/ossec/etc/ossec.conf`:

```xml
<integration>
  <name>custom-high-email</name>
  <hook_url>you@example.com</hook_url>
  <level>12</level>
  <alert_format>json</alert_format>
</integration>
```

The script expects `/usr/bin/msmtp` to be configured for outbound mail.

## Large Upload Detection

### Windows

Run elevated PowerShell:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\agents\windows\install-windows-upload-watch.ps1
```

The installer creates:

- Scheduled task: `\Wazuh\Wazuh Upload Watch`
- Alert log: `C:\ProgramData\Wazuh\custom\upload-watch-events.log`
- Debug log: `C:\ProgramData\Wazuh\custom\upload-watch.log`

Collect the alert log with Wazuh:

```xml
<localfile>
  <location>C:\ProgramData\Wazuh\custom\upload-watch-events.log</location>
  <log_format>syslog</log_format>
</localfile>
```

### Linux

Install the script where the Wazuh agent or manager can run it:

```sh
sudo install -o root -g wazuh -m 0750 agents/linux/upload-watch.sh /var/ossec/integrations/upload-watch.sh
```

Example command localfile:

```xml
<localfile>
  <log_format>command</log_format>
  <command>/var/ossec/integrations/upload-watch.sh --threshold-bytes 1073741824 --state-file /var/ossec/queue/upload-watch.state</command>
  <alias>large outbound upload watch</alias>
  <frequency>300</frequency>
</localfile>
```

## MSSQL Port Probe Detection

If TCP/1433 should not be open, use it as a network tripwire.

For Linux hosts, the iptables logging helper emits kernel logs matching rule `100500`:

```sh
sudo ./agents/linux/wazuh-mssql-probe-log.sh
```

If a host has nothing listening on TCP/1433 and you want accepted connection context instead of firewall logs, use the sample listener:

```sh
sudo ./agents/linux/wazuh-mssql-probe-listener.py
```

For Windows hosts, enable Windows Firewall logging and collect:

```xml
<localfile>
  <location>C:\Windows\System32\LogFiles\Firewall\pfirewall.log</location>
  <log_format>syslog</log_format>
</localfile>
```

## Pi-hole Malicious Domain Alerts

Add known-bad domains to:

```text
/var/ossec/etc/lists/malicious-ioc/malicious-domains
```

Build the CDB list:

```sh
sudo /var/ossec/bin/wazuh-cdb -f /var/ossec/etc/lists/malicious-ioc/malicious-domains
sudo systemctl restart wazuh-manager
```

Pi-hole logs must be collected by a Wazuh agent on the Pi-hole host.

## Stable Manager DNS Name

Point agents at a DNS name, not a changing manager IP:

```text
wazuh.example.com -> 192.0.2.10
```

Then run the platform helper:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\agents\windows\configure-windows-wazuh-dns.ps1 -ManagerName wazuh.example.com
```

```sh
sudo ./agents/macos/configure-mac-wazuh-dns.sh wazuh.example.com
```
