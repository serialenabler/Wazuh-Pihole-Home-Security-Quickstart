param(
  [switch]$SendTestAlert
)

# Run from elevated PowerShell on a Windows host with a Wazuh agent installed.
$ErrorActionPreference = 'Stop'

$BaseDir = 'C:\ProgramData\Wazuh\custom'
$WatchScript = Join-Path $BaseDir 'upload-watch.ps1'
$AlertLog = Join-Path $BaseDir 'upload-watch-events.log'
$TaskName = 'Wazuh Upload Watch'
$TaskPath = '\Wazuh\'
$EventSource = 'WazuhUploadWatch'

New-Item -ItemType Directory -Path $BaseDir -Force | Out-Null
if (-not (Test-Path $AlertLog)) {
  New-Item -ItemType File -Path $AlertLog -Force | Out-Null
}

if (-not [System.Diagnostics.EventLog]::SourceExists($EventSource)) {
  New-EventLog -LogName Application -Source $EventSource
}

@'
$ErrorActionPreference = 'Stop'

$BaseDir = 'C:\ProgramData\Wazuh\custom'
$StatePath = Join-Path $BaseDir 'upload-watch-state.json'
$ConnectionStatePath = Join-Path $BaseDir 'upload-watch-connections.json'
$DebugLog = Join-Path $BaseDir 'upload-watch.log'
$AlertLog = Join-Path $BaseDir 'upload-watch-events.log'
$EventSource = 'WazuhUploadWatch'
$ThresholdBytes = 1073741824
$ThresholdMiB = 1024
$WindowSeconds = 1800
$CooldownSeconds = 900
$ConnectionSampleSeconds = 55
$ConnectionSampleIntervalSeconds = 5
$Now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

function Write-DebugLog {
  param([string]$Message)
  $stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  try {
    Add-LineShared -Path $DebugLog -Line "$stamp $Message"
  } catch {}
}

function Add-LineShared {
  param(
    [string]$Path,
    [string]$Line
  )

  $bytes = [System.Text.Encoding]::UTF8.GetBytes($Line + [Environment]::NewLine)
  for ($i = 0; $i -lt 10; $i++) {
    try {
      $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
      try {
        $stream.Write($bytes, 0, $bytes.Length)
      } finally {
        $stream.Close()
      }
      return
    } catch {
      Start-Sleep -Milliseconds 250
    }
  }

  throw "Unable to append to $Path after retries"
}

function Write-UploadAlert {
  param([string]$Message)
  $stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  try {
    Add-LineShared -Path $AlertLog -Line "$stamp $Message"
  } catch {
    Write-DebugLog "alert_file_write_failed=$($_.Exception.Message)"
  }
  Write-EventLog -LogName Application -Source $EventSource -EntryType Warning -EventId 1000 -Message $Message
  Write-Output $Message
  Write-DebugLog "alert_sent $Message"
}

function Normalize-Name {
  param([string]$Name)
  if ([string]::IsNullOrWhiteSpace($Name)) { return 'unknown' }
  return ($Name -replace '[\s,/:=()#]', '_')
}

function Normalize-DnsName {
  param([string]$Name)
  if ([string]::IsNullOrWhiteSpace($Name)) { return $null }
  $clean = $Name.Trim().TrimEnd('.')
  if ([string]::IsNullOrWhiteSpace($clean)) { return $null }
  return ($clean -replace '[\s,\[\]]', '_')
}

function Get-DnsCacheMap {
  $namesByIp = @{}

  try {
    Get-DnsClientCache -ErrorAction Stop |
      Where-Object { $_.Data -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_.Name } |
      ForEach-Object {
        $dnsName = Normalize-DnsName $_.Name
        if ($dnsName) {
          $ip = [string]$_.Data
          if (-not $namesByIp.ContainsKey($ip)) {
            $namesByIp[$ip] = [System.Collections.Generic.List[string]]::new()
          }
          if (-not $namesByIp[$ip].Contains($dnsName)) {
            $namesByIp[$ip].Add($dnsName)
          }
        }
      }
  } catch {
    return @{}
  }

  $map = @{}
  foreach ($ip in $namesByIp.Keys) {
    $names = @($namesByIp[$ip])
    $preferred = @($names | Where-Object { $_ -match '(?i)(^|[.-])ftp[.-]' } | Select-Object -First 1)
    if ($preferred.Count -gt 0) {
      $map[$ip] = $preferred[0]
    } elseif ($names.Count -gt 0) {
      $map[$ip] = $names[0]
    }
  }

  return $map
}

function To-Int64 {
  param(
    $Value,
    [Int64]$Default = 0
  )

  try {
    if ($null -eq $Value) {
      return $Default
    }
    if ($Value -is [array]) {
      if ($Value.Count -eq 0) {
        return $Default
      }
      $Value = @($Value | Where-Object { $null -ne $_ } | Select-Object -First 1)[0]
      if ($null -eq $Value) {
        return $Default
      }
    }
    return [Int64]$Value
  } catch {
    return $Default
  }
}

function Load-State {
  if (-not (Test-Path $StatePath)) {
    return @{}
  }

  try {
    $raw = Get-Content -Path $StatePath -Raw
    if ([string]::IsNullOrWhiteSpace($raw)) {
      return @{}
    }
    $json = $raw | ConvertFrom-Json
    $state = @{}
    foreach ($p in $json.PSObject.Properties) {
      if ($p.Name -eq '_meta') {
        continue
      }
      $state[$p.Name] = @{
        samples = @($p.Value.samples)
        last_alert = To-Int64 $p.Value.last_alert 0
      }
    }
    return $state
  } catch {
    Write-DebugLog "state_load_error=$($_.Exception.Message)"
    return @{}
  }
}

function Save-State {
  param([hashtable]$State)
  $State | ConvertTo-Json -Depth 8 | Set-Content -Path $StatePath -Encoding UTF8
}

function Get-CurrentConnections {
  $items = @()
  $dnsMap = Get-DnsCacheMap
  $conns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
    Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1$|0\.0\.0\.0$)' }

  foreach ($conn in $conns) {
    $remoteAddressText = [string]$conn.RemoteAddress
    $proc = 'unknown'
    try {
      $proc = (Get-Process -Id $conn.OwningProcess -ErrorAction Stop).ProcessName
    } catch {}
    $proc = Normalize-Name $proc
    $dnsSuffix = ''
    if ($dnsMap.ContainsKey($remoteAddressText)) {
      $dnsSuffix = "[$($dnsMap[$remoteAddressText])]"
    }
    $items += [pscustomobject]@{
      t = $Now
      item = "$proc/$($conn.OwningProcess):$($conn.LocalAddress):$($conn.LocalPort)->${remoteAddressText}:$($conn.RemotePort)$dnsSuffix"
    }
  }

  return $items
}

function Get-ConnectionSamples {
  $items = @()
  $deadline = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + $ConnectionSampleSeconds

  while ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -lt $deadline) {
    $script:Now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $items += @(Get-CurrentConnections)
    Start-Sleep -Seconds $ConnectionSampleIntervalSeconds
  }

  $script:Now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  $items += @(Get-CurrentConnections)

  $dedup = [ordered]@{}
  foreach ($item in $items) {
    if ($null -eq $item -or [string]::IsNullOrWhiteSpace($item.item)) {
      continue
    }
    $dedup[$item.item] = $item
  }

  return @($dedup.Values)
}

function Convert-ConnectionSummary {
  param(
    [object[]]$Connections,
    [int]$MaxItems = 10
  )

  $dedup = [ordered]@{}
  foreach ($conn in $Connections) {
    if ($null -eq $conn -or [string]::IsNullOrWhiteSpace($conn.item)) {
      continue
    }
    if (-not $dedup.Contains($conn.item)) {
      $dedup[$conn.item] = $conn.item
    }
  }

  $allItems = @($dedup.Values)
  $priority = @($allItems | Where-Object { $_ -match '(?i)filezilla|ftp|->[^,]+:(20|21|989|990)(\[|$)' })
  $prioritySet = @{}
  foreach ($item in $priority) { $prioritySet[$item] = $true }
  $rest = @($allItems | Where-Object { -not $prioritySet.ContainsKey($_) })
  $items = @($priority + $rest | Select-Object -First $MaxItems)
  if ($items.Count -eq 0) {
    return 'none'
  }
  return ($items -join ',')
}

function Load-ConnectionHistory {
  if (-not (Test-Path $ConnectionStatePath)) {
    return @()
  }

  try {
    $raw = Get-Content -Path $ConnectionStatePath -Raw
    if ([string]::IsNullOrWhiteSpace($raw)) {
      return @()
    }
    return @($raw | ConvertFrom-Json | Where-Object { $_ -and $_.item })
  } catch {
    Write-DebugLog "connection_history_load_error=$($_.Exception.Message)"
    return @()
  }
}

function Save-ConnectionHistory {
  param([object[]]$History)
  $History | ConvertTo-Json -Depth 4 | Set-Content -Path $ConnectionStatePath -Encoding UTF8
}

function Get-TransmitCounters {
  $counters = @()

  $raw = Get-CimInstance -ClassName Win32_PerfRawData_Tcpip_NetworkInterface -ErrorAction Stop |
    Where-Object {
      $_.Name -notmatch 'Loopback|isatap|Teredo|Bluetooth|Virtual|VMware|Hyper-V|Npcap|Pseudo|Miniport'
    }

  foreach ($item in $raw) {
    $tx = [Int64]$item.BytesSentPersec
    $name = Normalize-Name $item.Name
    $counters += [pscustomobject]@{
      Name = $name
      Tx = $tx
    }
  }

  return $counters
}

try {
  New-Item -ItemType Directory -Path $BaseDir -Force | Out-Null
  if (-not (Test-Path $AlertLog)) {
    New-Item -ItemType File -Path $AlertLog -Force | Out-Null
  }

  $state = Load-State
  $currentConnections = @(Get-ConnectionSamples)
  $connectionHistory = @(Load-ConnectionHistory)
  $connectionHistory += $currentConnections
  $connectionHistory = @($connectionHistory |
    Where-Object { $_ -and ((To-Int64 $_.t 0) -ge ($Now - $WindowSeconds)) } |
    Sort-Object { To-Int64 $_.t 0 } -Descending)
  Save-ConnectionHistory $connectionHistory
  $connections = Convert-ConnectionSummary -Connections $currentConnections -MaxItems 20
  $recentConnections = Convert-ConnectionSummary -Connections $connectionHistory -MaxItems 80
  $newState = @{}
  $adapterCount = 0
  $counters = @(Get-TransmitCounters)

  foreach ($counter in $counters) {
    $adapterCount++
    $name = $counter.Name
    $tx = [Int64]$counter.Tx

    $samples = @()
    $lastAlert = 0
    if ($state.ContainsKey($name)) {
      $samples = @($state[$name].samples)
      $lastAlert = To-Int64 $state[$name].last_alert 0
    }

    $samples = @($samples | Where-Object {
      $_ -and ((To-Int64 $_.t 0) -ge ($Now - $WindowSeconds)) -and ((To-Int64 $_.tx 0) -le $tx)
    })

    $oldestTx = $tx
    $oldestTime = $Now
    if ($samples.Count -gt 0) {
      $oldest = @($samples | Sort-Object { To-Int64 $_.t 0 } | Select-Object -First 1)[0]
      $oldestTx = To-Int64 $oldest.tx $tx
      $oldestTime = To-Int64 $oldest.t $Now
    }

    $delta = $tx - $oldestTx
    $window = $Now - $oldestTime
    if ($window -le 0) { $window = 1 }

    $samples += [pscustomobject]@{ t = $Now; tx = $tx }
    $samples = @($samples | Sort-Object { To-Int64 $_.t 0 })

    Write-DebugLog "adapter=$name tx=$tx delta=$delta window_seconds=$window threshold_bytes=$ThresholdBytes samples=$($samples.Count)"

    if (($delta -ge $ThresholdBytes) -and (($Now - $lastAlert) -ge $CooldownSeconds)) {
      $mib = [math]::Floor($delta / 1048576)
      $message = "wazuh-upload-watch: massive_upload interface=$name bytes=$delta mib=$mib threshold_bytes=$ThresholdBytes threshold_mib=$ThresholdMiB window_seconds=$window connections=$connections recent_connections=$recentConnections"
      Write-UploadAlert $message
      $lastAlert = $Now
    }

    $newState[$name] = @{
      samples = $samples
      last_alert = $lastAlert
    }
  }

  $newState['_meta'] = @{
    last_run = $Now
    adapter_count = $adapterCount
  }

  Save-State $newState
  Write-DebugLog "run_complete adapters=$adapterCount current_connections=$($currentConnections.Count) recent_connections=$($connectionHistory.Count)"
} catch {
  Write-DebugLog "fatal_error=$($_.Exception.Message)"
  throw
}
'@ | Set-Content -Path $WatchScript -Encoding UTF8

$action = New-ScheduledTaskAction `
  -Execute 'powershell.exe' `
  -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$WatchScript`""

$trigger = New-ScheduledTaskTrigger `
  -Once `
  -At (Get-Date).AddMinutes(1) `
  -RepetitionInterval (New-TimeSpan -Minutes 1) `
  -RepetitionDuration (New-TimeSpan -Days 3650)

$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew

Register-ScheduledTask `
  -TaskName $TaskName `
  -TaskPath $TaskPath `
  -Action $action `
  -Trigger $trigger `
  -Principal $principal `
  -Settings $settings `
  -Force | Out-Null

Start-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath

if ($SendTestAlert) {
  $message = 'wazuh-upload-watch: massive_upload test_marker=windows-install-test-v8 interface=test0 bytes=1073741824 mib=1024 threshold_bytes=1073741824 threshold_mib=1024 window_seconds=300 connections=filezilla/1234:192.0.2.50:50000->203.0.113.21:21[ftp.example.com] recent_connections=none'
  $stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  try {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes("$stamp $message" + [Environment]::NewLine)
    $stream = [System.IO.File]::Open($AlertLog, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
    try {
      $stream.Write($bytes, 0, $bytes.Length)
    } finally {
      $stream.Close()
    }
  } catch {
    Write-Warning "Could not append to ${AlertLog}: $($_.Exception.Message)"
  }
  Write-EventLog -LogName Application -Source $EventSource -EntryType Warning -EventId 1000 -Message $message
  Write-Output $message
}

Write-Output "Installed $TaskPath$TaskName. Detection threshold is 1 GiB over a 30 minute rolling window, checked every 1 minute."
Write-Output "Connection sampling: every 5 seconds during each task run."
Write-Output "Connection enrichment: DNS cache names are appended when available; FTP/FileZilla entries are prioritized."
Write-Output "Connection history: C:\ProgramData\Wazuh\custom\upload-watch-connections.json"
Write-Output "Alert log collected by Wazuh: C:\ProgramData\Wazuh\custom\upload-watch-events.log"
Write-Output "Debug log: C:\ProgramData\Wazuh\custom\upload-watch.log"
