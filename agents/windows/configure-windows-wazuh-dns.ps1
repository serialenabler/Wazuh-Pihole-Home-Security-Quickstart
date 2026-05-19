param(
  [string]$ManagerName = 'wazuh.example.com'
)

# Run from elevated PowerShell on a Windows host with the Wazuh agent installed.
$ErrorActionPreference = 'Stop'

$conf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'

if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this from elevated PowerShell.'
}

if (-not (Test-Path $conf)) {
  throw "Missing Wazuh agent config: $conf"
}

try {
  $resolved = Resolve-DnsName -Name $ManagerName -Type A -ErrorAction Stop |
    Where-Object { $_.IPAddress } |
    Select-Object -ExpandProperty IPAddress -First 1
  Write-Output "$ManagerName resolves to $resolved"
} catch {
  Write-Warning "Could not resolve $ManagerName from this host yet. Updating Wazuh config anyway."
}

$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss')
$backup = "$conf.bak.$stamp"
Copy-Item -Path $conf -Destination $backup -Force

[xml]$xml = Get-Content -Path $conf -Raw
$addressNodes = @($xml.SelectNodes('/ossec_config/client/server/address'))

if ($addressNodes.Count -eq 0) {
  throw 'Could not find <client><server><address> in ossec.conf'
}

foreach ($node in $addressNodes) {
  $node.'#text' = $ManagerName
}

$settings = New-Object System.Xml.XmlWriterSettings
$settings.Indent = $true
$settings.Encoding = New-Object System.Text.UTF8Encoding($false)
$writer = [System.Xml.XmlWriter]::Create($conf, $settings)
$xml.Save($writer)
$writer.Close()

Restart-Service WazuhSvc

Write-Output "Updated Wazuh manager address to $ManagerName"
Write-Output "Backup saved at $backup"
Write-Output 'Restarted WazuhSvc'
