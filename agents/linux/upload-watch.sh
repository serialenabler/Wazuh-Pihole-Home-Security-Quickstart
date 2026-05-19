#!/bin/sh
set -eu

threshold_bytes=1073741824
state_file=/var/ossec/queue/upload-watch.state

snapshot_connections() {
  if ! command -v ss >/dev/null 2>&1; then
    printf 'unavailable'
    return
  fi

  out="$(
    ss -H -tunp state established 2>/dev/null | {
      count=0
      while read -r proto recvq sendq local_addr peer_addr rest; do
        case "$local_addr" in
          127.*|::1*|\[::1\]*)
            continue
            ;;
        esac

        case "$peer_addr" in
          127.*|::1*|\[::1\]*)
            continue
            ;;
        esac

        proc="$(printf '%s' "$rest" | sed -n 's/.*users:(("\([^"]*\)".*/\1/p')"
        pid="$(printf '%s' "$rest" | sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p')"
        [ -n "$proc" ] || proc=unknown
        [ -n "$pid" ] || pid=unknown
        proc="$(printf '%s' "$proc" | tr ' ,:=/' '_____')"

        if [ "$count" -gt 0 ]; then
          printf ','
        fi
        printf '%s/%s:%s->%s' "$proc" "$pid" "$local_addr" "$peer_addr"

        count=$((count + 1))
        if [ "$count" -ge 10 ]; then
          break
        fi
      done
    }
  )"

  [ -n "$out" ] || out=none
  printf '%s' "$out"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --threshold-bytes)
      threshold_bytes="$2"
      shift 2
      ;;
    --state-file)
      state_file="$2"
      shift 2
      ;;
    *)
      echo "wazuh-upload-watch: error unknown_arg=$1"
      exit 1
      ;;
  esac
done

now_epoch="$(date +%s)"
tmp_state="${state_file}.$$"

mkdir -p "$(dirname "$state_file")"
: > "$tmp_state"

while IFS= read -r line; do
  case "$line" in
    *:*) ;;
    *) continue ;;
  esac

  iface="${line%%:*}"
  iface="$(printf '%s' "$iface" | tr -d '[:space:]')"

  case "$iface" in
    lo|docker*|br-*|veth*|virbr*|tun*|tap*)
      continue
      ;;
  esac

  stats="${line#*:}"
  # /proc/net/dev fields after iface:
  # rx bytes packets errs drop fifo frame compressed multicast tx bytes ...
  set -- $stats
  tx_bytes="$9"

  printf '%s %s %s\n' "$iface" "$tx_bytes" "$now_epoch" >> "$tmp_state"

  previous=""
  if [ -f "$state_file" ]; then
    previous="$(awk -v iface="$iface" '$1 == iface { print $2 " " $3; exit }' "$state_file")"
  fi

  [ -n "$previous" ] || continue

  previous_tx="$(printf '%s\n' "$previous" | awk '{ print $1 }')"
  previous_epoch="$(printf '%s\n' "$previous" | awk '{ print $2 }')"

  if [ "$tx_bytes" -lt "$previous_tx" ]; then
    continue
  fi

  delta_bytes=$((tx_bytes - previous_tx))
  window_seconds=$((now_epoch - previous_epoch))

  if [ "$window_seconds" -le 0 ]; then
    window_seconds=1
  fi

  if [ "$delta_bytes" -ge "$threshold_bytes" ]; then
    mib=$((delta_bytes / 1048576))
    threshold_mib=$((threshold_bytes / 1048576))
    connections="$(snapshot_connections)"
    echo "wazuh-upload-watch: massive_upload interface=$iface bytes=$delta_bytes mib=$mib threshold_bytes=$threshold_bytes threshold_mib=$threshold_mib window_seconds=$window_seconds connections=$connections"
  fi
done < /proc/net/dev

mv "$tmp_state" "$state_file"
