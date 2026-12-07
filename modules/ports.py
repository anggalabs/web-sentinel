"""
Fast Multi-threaded Port and Banner Scanner.
Reads server-speaks-first banners (SSH/FTP/SMTP) before probing client-speaks-first protocols (HTTP/Redis).
"""

import ssl
import socket
from concurrent.futures import as_completed

from core.concurrency import ScanThreadPool
from core.ui import print_info, print_success, print_warning, print_table, Colors
from core.config import TOP_WEB_PORTS


def _grab_banner(sock: socket.socket, target_host: str, port: int, timeout: float) -> str:
    """Attempt server-speaks-first banner read, then protocol probe if silent."""
    # 1. Server-speaks-first services (SSH, FTP, SMTP, POP3, IMAP)
    try:
        sock.settimeout(min(0.8, timeout))
        initial = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        if initial:
            return initial.splitlines()[0][:50]
    except socket.timeout:
        pass
    except Exception:
        return "-"

    # 2. Client-speaks-first probe
    try:
        sock.settimeout(timeout)
        if port in (443, 8443):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(sock, server_hostname=target_host) as ssock:
                ssock.sendall(f"HEAD / HTTP/1.0\r\nHost: {target_host}\r\n\r\n".encode())
                raw = ssock.recv(1024).decode("utf-8", errors="ignore").strip()
        elif port == 6379:
            sock.sendall(b"PING\r\n")
            raw = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        else:
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {target_host}\r\n\r\n".encode())
            raw = sock.recv(1024).decode("utf-8", errors="ignore").strip()

        if raw:
            # Prefer Server header if HTTP response
            for line in raw.splitlines():
                if line.lower().startswith("server:"):
                    return line[:50]
            return raw.splitlines()[0][:50]
    except Exception:
        pass
    return "-"


def check_port(target_ip: str, target_host: str, port: int, service_name: str, timeout: float):
    """Attempt TCP connect to target_ip:port and grab banner cleanly."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if s.connect_ex((target_ip, port)) == 0:
            banner = _grab_banner(s, target_host, port, timeout)
            return (port, service_name, "OPEN", banner or "-")
    except Exception:
        pass
    finally:
        try:
            s.close()
        except Exception:
            pass
    return None


def run_port_scanner(target_host: str, ports_dict: dict = None, threads: int = 20, timeout: float = 1.5, cancel_event=None):
    """Main runner for multi-threaded TCP Port & Banner Scanner."""
    ports_to_scan = ports_dict if ports_dict else TOP_WEB_PORTS

    print_info(f"Resolving host: {Colors.BOLD}{target_host}{Colors.RESET}")
    try:
        target_ip = socket.gethostbyname(target_host)
        print_success(f"Target IP: {Colors.CYAN}{target_ip}{Colors.RESET}")
    except socket.gaierror as e:
        print_warning(f"Could not resolve {target_host}: {e}")
        return {"error": str(e), "open_ports": []}

    print_info(f"Scanning {len(ports_to_scan)} common ports with {threads} threads...")

    open_ports = []
    with ScanThreadPool(max_workers=threads, cancel_event=cancel_event) as executor:
        futures = {
            executor.submit(check_port, target_ip, target_host, port, svc, timeout): port
            for port, svc in ports_to_scan.items()
        }
        for future in as_completed(futures):
            if cancel_event is not None and cancel_event.is_set():
                break
            res = future.result()
            if res:
                open_ports.append(res)
                print_success(f"Port {res[0]} ({res[1]}) is OPEN [{res[3]}]")

    open_ports.sort(key=lambda x: x[0])

    table_rows = [[str(p), svc, status, banner] for p, svc, status, banner in open_ports]
    print("\n")
    print_table(["Port", "Service", "State", "Banner / Info"], table_rows)

    return {
        "target_ip": target_ip,
        "total_open": len(open_ports),
        "open_ports": [f"{p}/{svc} ({banner})" for p, svc, status, banner in open_ports],
    }
