#!/usr/bin/env python3
import os
import signal
import socket
import sys
import time

HOST = '0.0.0.0'
PORT = 1433
LOG_FILE = '/var/log/wazuh-mssql-probe.log'

running = True


def handle_signal(signum, frame):
    global running
    running = False


def log(message):
    timestamp = time.strftime('%b %d %H:%M:%S')
    line = f'{timestamp} wazuh-mssql-probe-listener: {message}\n'
    with open(LOG_FILE, 'a', encoding='utf-8') as handle:
        handle.write(line)
    print(line, end='', flush=True)


def main():
    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen(64)
        server.settimeout(1)
        log(f'wazuh-mssql-probe: listener_started listen={HOST}:{PORT}')

        while running:
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue

            src_ip, src_port = addr[0], addr[1]
            dst_ip, dst_port = conn.getsockname()[0], conn.getsockname()[1]
            log(
                'wazuh-mssql-probe: '
                f'SRC={src_ip} SPT={src_port} DST={dst_ip} '
                f'DPT={dst_port} PROTO=TCP action=accepted_closed'
            )
            conn.close()

    log(f'wazuh-mssql-probe: listener_stopped listen={HOST}:{PORT}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
