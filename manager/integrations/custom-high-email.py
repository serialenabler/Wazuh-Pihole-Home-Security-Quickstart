#!/usr/bin/env python3
import json
import ipaddress
import os
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formatdate

WAZUH_PATH = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
LOG_FILE = os.path.join(WAZUH_PATH, 'logs', 'integrations.log')
MSMTP = '/usr/bin/msmtp'
DEFAULT_RECIPIENT = 'you@example.com'
FROM_ADDR = 'wazuh-alerts@example.com'
DOMAIN_RE = re.compile(
    r'(?<![\w@/\\-])'
    r'((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+'
    r'(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]+))'
    r'(?=[:/?#\s,;)\]}>\"' + "'" + r']|$)'
)
IPV4_RE = re.compile(r'\b((?:\d{1,3}\.){3}\d{1,3})\b')
CONNECTION_REMOTE_IPV4_RE = re.compile(r'->((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?')
UPLOAD_KV_RE = re.compile(r'\b([A-Za-z_][A-Za-z0-9_]*)=')
UPLOAD_CONN_RE = re.compile(
    r'([^,/=\s]+)/(?:([0-9]+)|unknown):'
    r'((?:\d{1,3}\.){3}\d{1,3}):([0-9]+)->'
    r'((?:\d{1,3}\.){3}\d{1,3}):([0-9]+)'
    r'(?:\[([^\],\s]+)\])?'
)
UPLOAD_INTERESTING_PORTS = {'20', '21', '989', '990'}
UPLOAD_NOISY_PROCESSES = {
    'chrome',
    'discord',
    'discordcanary',
    'dropbox',
    'explorer',
    'hd-player',
    'msedge',
    'slack',
    'startmenuexperiencehost',
    'svchost',
}
ALIAS_FILE = '/etc/wazuh-network-device-aliases'
IPTABLES_SRC_RE = re.compile(r'\bSRC=((?:\d{1,3}\.){3}\d{1,3})\b')
IPTABLES_MAC_RE = re.compile(r'\bMAC=([0-9A-Fa-f:]{17}(?::[0-9A-Fa-f:]{17}){1,2})\b')
WINDOWS_FIREWALL_RE = re.compile(
    r'\b(?:DROP|ALLOW)\s+TCP\s+'
    r'((?:\d{1,3}\.){3}\d{1,3})\s+'
    r'((?:\d{1,3}\.){3}\d{1,3})\s+'
    r'\S+\s+1433(?:\s|$)'
)


def log(message):
    timestamp = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    with open(LOG_FILE, 'a', encoding='utf-8') as handle:
        handle.write(f'{timestamp} custom-high-email: {message}\n')


def safe_text(value, default='unknown'):
    if value is None:
        return default
    return str(value).replace('\r', ' ').strip() or default


def defang_text(value):
    text = safe_text(value, '')
    text = re.sub(r'(?i)\bhttps://', 'hxxps://', text)
    text = re.sub(r'(?i)\bhttp://', 'hxxp://', text)
    text = DOMAIN_RE.sub(lambda match: match.group(1).replace('.', '[.]'), text)
    text = IPV4_RE.sub(lambda match: match.group(1).replace('.', '[.]'), text)
    return text


def nested_get(data, path):
    current = data
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def clean_windows_path(value):
    text = safe_text(value, '')
    if text.startswith('file:_'):
        return text[6:]
    if text.startswith('file:'):
        return text[5:]
    return text


def first_value(alert, paths):
    for path in paths:
        value = nested_get(alert, path)
        if value not in (None, ''):
            return value
    return None


def is_lookup_candidate(ip_text):
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_multicast or ip.is_unspecified)


def reverse_dns(ip_text):
    try:
        result = subprocess.run(
            ['getent', 'hosts', ip_text],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None

    if result.returncode != 0:
        return None

    parts = result.stdout.split()
    if len(parts) < 2:
        return None
    return parts[1].rstrip('.')


def upload_connection_rdns_details(full_log):
    if 'connections=' not in full_log and 'recent_connections=' not in full_log:
        return ''

    seen = []
    for match in CONNECTION_REMOTE_IPV4_RE.finditer(full_log):
        ip_text = match.group(1)
        if ip_text not in seen and is_lookup_candidate(ip_text):
            seen.append(ip_text)
        if len(seen) >= 10:
            break

    if not seen:
        return ''

    lines = []
    for ip_text in seen:
        hostname = reverse_dns(ip_text)
        lines.append(f'{ip_text} -> {hostname or "no PTR"}')

    return 'Reverse DNS:\n' + '\n'.join(lines)


def parse_upload_fields(full_log):
    fields = {}
    matches = list(UPLOAD_KV_RE.finditer(full_log))
    for index, match in enumerate(matches):
        key = match.group(1)
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(full_log)
        fields[key] = full_log[start:end].strip().rstrip(',')
    return fields


def parse_upload_connections(value):
    if not value or value == 'none':
        return []

    rows = []
    for item in value.split(','):
        item = item.strip()
        match = UPLOAD_CONN_RE.match(item)
        if match:
            process, pid, local_ip, local_port, remote_ip, remote_port, host = match.groups()
            rows.append({
                'process': process,
                'pid': pid or 'unknown',
                'local_ip': local_ip,
                'local_port': local_port,
                'remote_ip': remote_ip,
                'remote_port': remote_port,
                'host': host,
                'raw': item,
            })
        elif item:
            rows.append({'raw': item})
    return rows


def upload_connection_key(row):
    if 'process' not in row:
        return ('raw', row.get('raw', ''))
    return (
        row.get('process', '').lower(),
        row.get('pid', ''),
        row.get('local_ip', ''),
        row.get('local_port', ''),
        row.get('remote_ip', ''),
        row.get('remote_port', ''),
    )


def upload_connection_score(row):
    text = row.get('raw', '').lower()
    process = row.get('process', '').lower()
    remote_port = row.get('remote_port', '')
    host = (row.get('host') or '').lower()
    score = 0

    if 'filezilla' in text:
        score -= 100
    if 'ftp' in text or 'ftp' in host:
        score -= 90
    if remote_port in UPLOAD_INTERESTING_PORTS:
        score -= 80
    if process in UPLOAD_NOISY_PROCESSES:
        score += 10

    return score


def combine_upload_connections(*groups):
    deduped = {}
    ordered = []
    index = 0
    for group in groups:
        for row in group:
            key = upload_connection_key(row)
            existing = deduped.get(key)
            if existing:
                if not existing.get('host') and row.get('host'):
                    existing['host'] = row['host']
                continue
            row = dict(row)
            row['_index'] = index
            deduped[key] = row
            ordered.append(row)
            index += 1

    return sorted(ordered, key=lambda row: (upload_connection_score(row), row.get('_index', 0)))


def format_connection_rows(title, rows, max_rows):
    if not rows:
        return f'{title}: none'

    lines = [f'{title}:']
    for row in rows[:max_rows]:
        if 'process' not in row:
            lines.append(f'  - {row["raw"]}')
            continue
        host_name = row.get('host') or (reverse_dns(row['remote_ip']) if is_lookup_candidate(row['remote_ip']) else None)
        host = f' ({host_name})' if host_name else ''
        lines.append(
            f'  - {row["process"]} pid={row["pid"]} '
            f'{row["local_ip"]}:{row["local_port"]} -> '
            f'{row["remote_ip"]}:{row["remote_port"]}{host}'
        )
    if len(rows) > max_rows:
        lines.append(f'  ... {len(rows) - max_rows} more')
    return '\n'.join(lines)


def upload_alert_details(full_log):
    if 'wazuh-upload-watch: massive_upload' not in full_log:
        return ''

    fields = parse_upload_fields(full_log)
    lines = ['Upload summary:']
    if fields.get('interface'):
        lines.append(f'Interface: {fields["interface"]}')
    if fields.get('mib') or fields.get('bytes'):
        lines.append(f'Observed upload: {fields.get("mib", "unknown")} MiB ({fields.get("bytes", "unknown")} bytes)')
    if fields.get('threshold_mib') or fields.get('threshold_bytes'):
        lines.append(f'Threshold: {fields.get("threshold_mib", "unknown")} MiB ({fields.get("threshold_bytes", "unknown")} bytes)')
    if fields.get('window_seconds'):
        lines.append(f'Window: {fields["window_seconds"]} seconds')
    if fields.get('test_marker'):
        lines.append(f'Test marker: {fields["test_marker"]}')

    current = parse_upload_connections(fields.get('connections'))
    recent = parse_upload_connections(fields.get('recent_connections'))
    observed = combine_upload_connections(current, recent)

    lines.append('')
    lines.append(format_connection_rows('Connections observed during upload window', observed, 35))

    return '\n'.join(lines)


def is_upload_alert(full_log):
    return 'wazuh-upload-watch: massive_upload' in full_log


def upload_pretty_log(full_log):
    if 'wazuh-upload-watch: massive_upload' not in full_log:
        return full_log

    fields = parse_upload_fields(full_log)
    lines = []
    for key in (
        'interface',
        'bytes',
        'mib',
        'threshold_bytes',
        'threshold_mib',
        'window_seconds',
        'test_marker',
    ):
        if key in fields:
            lines.append(f'{key}: {fields[key]}')

    for title, key, limit in (
        ('connections', 'connections', 20),
        ('recent_connections', 'recent_connections', 40),
    ):
        rows = parse_upload_connections(fields.get(key))
        if not rows:
            continue
        lines.append('')
        lines.append(format_connection_rows(title, rows, limit))

    return '\n'.join(lines) if lines else full_log


def normalize_mac(mac_text):
    if not mac_text:
        return None
    text = mac_text.strip().lower().replace('-', ':')
    parts = text.split(':')
    if len(parts) != 6 or any(len(part) != 2 for part in parts):
        return None
    return ':'.join(parts)


def load_device_aliases():
    by_ip = {}
    by_mac = {}
    try:
        with open(ALIAS_FILE, encoding='utf-8') as handle:
            lines = handle.readlines()
    except OSError:
        return by_ip, by_mac

    for line in lines:
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        try:
            parts = shlex.split(line)
        except ValueError:
            continue

        record = {}
        for part in parts:
            if '=' not in part:
                continue
            key, value = part.split('=', 1)
            record[key] = value

        ip_text = record.get('ip')
        mac_text = normalize_mac(record.get('mac'))
        if ip_text:
            by_ip[ip_text] = record
        if mac_text:
            by_mac[mac_text] = record

    return by_ip, by_mac


def neighbor_mac_for_ip(ip_text):
    try:
        result = subprocess.run(
            ['ip', 'neigh', 'show', ip_text],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None

    match = re.search(r'\blladdr\s+([0-9A-Fa-f:]{17})\b', result.stdout)
    return normalize_mac(match.group(1)) if match else None


def source_mac_from_iptables(full_log):
    match = IPTABLES_MAC_RE.search(full_log)
    if not match:
        return None

    mac_parts = match.group(1).split(':')
    if len(mac_parts) >= 12:
        return normalize_mac(':'.join(mac_parts[6:12]))
    return None


def source_ip_from_alert(alert, full_log):
    for path in (
        ('data', 'srcip'),
        ('srcip',),
    ):
        value = nested_get(alert, path)
        if value:
            return safe_text(value, '')

    match = IPTABLES_SRC_RE.search(full_log)
    if match:
        return match.group(1)

    match = WINDOWS_FIREWALL_RE.search(full_log)
    if match:
        return match.group(1)

    return None


def mssql_source_host_details(alert, full_log):
    rule = alert.get('rule', {})
    groups = rule.get('groups', [])
    if not isinstance(groups, list):
        groups = [safe_text(groups, '')]

    is_mssql_probe = safe_text(rule.get('id')) in {'100500', '100501'} or (
        'network_probe' in groups and 'mssql' in groups
    )
    if not is_mssql_probe:
        return ''

    src_ip = source_ip_from_alert(alert, full_log)
    if not src_ip:
        return ''

    by_ip, by_mac = load_device_aliases()
    src_mac = source_mac_from_iptables(full_log) or neighbor_mac_for_ip(src_ip)
    record = by_ip.get(src_ip) or (by_mac.get(src_mac) if src_mac else None)
    ptr = reverse_dns(src_ip) if is_lookup_candidate(src_ip) else None

    lines = ['MSSQL probe source:']
    lines.append(f'Source IP: {src_ip}')
    if src_mac:
        lines.append(f'Source MAC: {src_mac}')

    if record:
        hostname = record.get('hostname') or record.get('alias') or 'unknown'
        lines.append(f'Known hostname: {hostname}')
        if record.get('alias'):
            lines.append(f'Alias: {record["alias"]}')
        if record.get('device_type'):
            lines.append(f'Device type: {record["device_type"]}')
        if record.get('model'):
            lines.append(f'Model: {record["model"]}')
        if record.get('connection_type'):
            lines.append(f'Connection: {record["connection_type"]}')
        if record.get('connected_ap'):
            lines.append(f'Connected AP: {record["connected_ap"]}')
    else:
        lines.append('Known hostname: unknown')

    if ptr:
        lines.append(f'Reverse DNS: {ptr}')

    return '\n'.join(lines)


def alert_details(alert):
    fields = [
        ('Event ID', [('data', 'win', 'system', 'eventID')]),
        ('Computer', [('data', 'win', 'system', 'computer')]),
        ('Provider', [('data', 'win', 'system', 'providerName')]),
        ('Threat', [
            ('data', 'win', 'eventdata', 'threat Name'),
            ('data', 'win', 'eventdata', 'threat_name'),
            ('data', 'win', 'eventdata', 'name'),
        ]),
        ('AV Severity', [
            ('data', 'win', 'eventdata', 'severity Name'),
            ('data', 'win', 'eventdata', 'severity'),
        ]),
        ('Category', [
            ('data', 'win', 'eventdata', 'category Name'),
            ('data', 'win', 'eventdata', 'category'),
        ]),
        ('Source', [
            ('data', 'win', 'eventdata', 'source Name'),
            ('data', 'win', 'eventdata', 'source'),
        ]),
        ('Origin', [
            ('data', 'win', 'eventdata', 'origin Name'),
            ('data', 'win', 'eventdata', 'origin'),
        ]),
        ('Detection Type', [
            ('data', 'win', 'eventdata', 'type Name'),
            ('data', 'win', 'eventdata', 'detection Type'),
        ]),
        ('Path', [
            ('data', 'win', 'eventdata', 'path'),
            ('data', 'win', 'eventdata', 'file'),
            ('data', 'win', 'eventdata', 'filename'),
            ('data', 'win', 'eventdata', 'targetFilename'),
        ]),
        ('Process', [
            ('data', 'win', 'eventdata', 'process Name'),
            ('data', 'win', 'eventdata', 'processName'),
            ('data', 'win', 'eventdata', 'image'),
        ]),
        ('User', [
            ('data', 'win', 'eventdata', 'detection User'),
            ('data', 'win', 'eventdata', 'targetUserName'),
            ('data', 'win', 'eventdata', 'user'),
        ]),
        ('Action', [
            ('data', 'win', 'eventdata', 'action Name'),
            ('data', 'win', 'eventdata', 'action'),
        ]),
        ('Action Status', [
            ('data', 'win', 'eventdata', 'additional Actions String'),
            ('data', 'win', 'eventdata', 'status'),
        ]),
        ('Error', [
            ('data', 'win', 'eventdata', 'error Description'),
            ('data', 'win', 'eventdata', 'error'),
        ]),
        ('Remediation User', [('data', 'win', 'eventdata', 'remediation User')]),
        ('Detection Time', [('data', 'win', 'eventdata', 'detection Time')]),
        ('Detection ID', [('data', 'win', 'eventdata', 'detection ID')]),
    ]

    lines = []
    for label, paths in fields:
        value = first_value(alert, paths)
        if value in (None, ''):
            continue
        text = clean_windows_path(value) if label == 'Path' else safe_text(value, '')
        if text and text != 'unknown':
            lines.append(f'{label}: {text}')

    return '\n'.join(lines)


def main(argv):
    if len(argv) < 2:
        log(f'bad arguments: {argv}')
        return 2

    alert_path = argv[1]
    recipient = argv[3] if len(argv) > 3 and argv[3] else DEFAULT_RECIPIENT

    with open(alert_path, encoding='utf-8') as handle:
        alert = json.load(handle)

    rule = alert.get('rule', {})
    agent = alert.get('agent', {})
    level = safe_text(rule.get('level'))
    description = safe_text(rule.get('description'), 'Wazuh alert')
    agent_name = safe_text(agent.get('name'), 'manager')
    rule_id = safe_text(rule.get('id'))
    alert_id = safe_text(alert.get('id'))
    timestamp = safe_text(alert.get('timestamp'))
    location = safe_text(alert.get('location'))
    full_log = safe_text(
        alert.get('full_log') or nested_get(alert, ('data', 'win', 'system', 'message')),
        '',
    )
    details = alert_details(alert)
    upload_alert = is_upload_alert(full_log)
    upload_details = upload_alert_details(full_log)
    rdns_details = '' if upload_alert else upload_connection_rdns_details(full_log)
    mssql_source_details = mssql_source_host_details(alert, full_log)
    detail_sections = [section for section in (details, upload_details, rdns_details, mssql_source_details) if section]
    details_block = f'\nDetails:\n' + '\n\n'.join(detail_sections) + '\n' if detail_sections else ''
    pretty_full_log = upload_pretty_log(full_log)
    full_log_block = '' if upload_alert else f'\nFull log:\n{pretty_full_log}\n'

    subject = defang_text(f'Wazuh level {level}: {description}')
    if len(subject) > 180:
        subject = subject[:177] + '...'

    body = defang_text(f'''Wazuh generated a high/critical alert.

Level: {level}
Rule: {rule_id} - {description}
Agent: {agent_name} (id: {safe_text(agent.get('id'))}, ip: {safe_text(agent.get('ip'))})
Location: {location}
Alert ID: {alert_id}
Timestamp: {timestamp}
Groups: {', '.join(rule.get('groups', [])) if isinstance(rule.get('groups'), list) else safe_text(rule.get('groups'), '')}
{details_block}
{full_log_block}
''')

    msg = EmailMessage()
    msg['From'] = FROM_ADDR
    msg['To'] = recipient
    msg['Subject'] = subject
    msg['Date'] = formatdate(localtime=True)
    msg.set_content(body)

    result = subprocess.run(
        [MSMTP, recipient],
        input=msg.as_bytes(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=90,
        check=False,
    )
    if result.returncode != 0:
        log(f'msmtp failed rc={result.returncode} stderr={result.stderr.decode(errors="replace").strip()}')
        return result.returncode

    log(f'sent level={level} rule={rule_id} alert={alert_id} to={recipient}')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv))
    except Exception as exc:
        log(f'error: {exc}')
        raise
