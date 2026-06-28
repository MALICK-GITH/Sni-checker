#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║           SNI TESTER - FURY DIAGNOSTIC TOOL          ║
║         by KINGS | Cyberpunk Network Suite           ║
╚══════════════════════════════════════════════════════╝
"""

import ssl
import socket
import json
import sys
import time
import threading
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
    from rich.text import Text
    from rich.live import Live
    from rich.columns import Columns
    from rich import box
    from rich.rule import Rule
except ImportError:
    print("Installation de rich...")
    import subprocess
    subprocess.run([sys.executable, "-m", "pip", "install", "rich", "--quiet"])
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
    from rich.text import Text
    from rich.live import Live
    from rich.columns import Columns
    from rich import box
    from rich.rule import Rule

console = Console()

# ═══════════════════════════════════════════════════════
#  CONFIG
# ═══════════════════════════════════════════════════════

HTTPS_PORTS = [443, 8443, 8444, 9443]
ALL_PORTS = [80, 443, 8080, 8000, 8443, 8444, 9443, 8081, 8888]
TIMEOUT = 5

BANNER = """
[bold cyan]
 ██████╗ ███╗   ██╗██╗    ████████╗███████╗███████╗████████╗███████╗██████╗ 
██╔════╝ ████╗  ██║██║    ╚══██╔══╝██╔════╝██╔════╝╚══██╔══╝██╔════╝██╔══██╗
╚█████╗  ██╔██╗ ██║██║       ██║   █████╗  ███████╗   ██║   █████╗  ██████╔╝
 ╚═══██╗ ██║╚██╗██║██║       ██║   ██╔══╝  ╚════██║   ██║   ██╔══╝  ██╔══██╗
██████╔╝ ██║ ╚████║██║       ██║   ███████╗███████║   ██║   ███████╗██║  ██║
╚═════╝  ╚═╝  ╚═══╝╚═╝       ╚═╝   ╚══════╝╚══════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
[/bold cyan]
[bold magenta]          ◆ FURY DIAGNOSTIC TOOL ◆ SNI NETWORK ANALYZER ◆[/bold magenta]
[bold yellow]      ⚡ by SOLITAIRE HACK 🇨🇮  |  Il est temps de devenir un vrai hacker ⚡[/bold yellow]
"""

# ═══════════════════════════════════════════════════════
#  CORE FUNCTIONS
# ═══════════════════════════════════════════════════════

def check_port_open(host: str, port: int, timeout: int = TIMEOUT) -> dict:
    """Vérifie si un port est ouvert (TCP connect)"""
    start = time.time()
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.close()
        latency = round((time.time() - start) * 1000, 2)
        return {"open": True, "latency_ms": latency, "error": None}
    except socket.timeout:
        return {"open": False, "latency_ms": None, "error": "TIMEOUT"}
    except ConnectionRefusedError:
        return {"open": False, "latency_ms": None, "error": "REFUSED"}
    except Exception as e:
        return {"open": False, "latency_ms": None, "error": str(e)[:40]}


def test_sni_handshake(host: str, port: int, sni_name: str = None, timeout: int = TIMEOUT) -> dict:
    """Test la poignée de main TLS avec SNI"""
    if sni_name is None:
        sni_name = host

    start = time.time()
    result = {
        "host": host,
        "port": port,
        "sni_name": sni_name,
        "success": False,
        "cert_cn": None,
        "cert_san": [],
        "cert_issuer": None,
        "cert_expiry": None,
        "tls_version": None,
        "cipher": None,
        "latency_ms": None,
        "error": None,
        "sni_match": False,
    }

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED

        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=sni_name) as tls_sock:
                latency = round((time.time() - start) * 1000, 2)
                result["latency_ms"] = latency
                result["success"] = True
                result["tls_version"] = tls_sock.version()
                result["cipher"] = tls_sock.cipher()[0]

                cert = tls_sock.getpeercert()

                # CN
                for field in cert.get("subject", []):
                    for key, val in field:
                        if key == "commonName":
                            result["cert_cn"] = val

                # SAN
                for field in cert.get("subjectAltName", []):
                    if field[0] == "DNS":
                        result["cert_san"].append(field[1])

                # Issuer
                for field in cert.get("issuer", []):
                    for key, val in field:
                        if key == "organizationName":
                            result["cert_issuer"] = val

                # Expiry
                not_after = cert.get("notAfter")
                if not_after:
                    result["cert_expiry"] = not_after

                # SNI match check
                all_names = result["cert_san"] + ([result["cert_cn"]] if result["cert_cn"] else [])
                for name in all_names:
                    clean = name.lstrip("*.")
                    if sni_name.endswith(clean) or sni_name == name:
                        result["sni_match"] = True
                        break

    except ssl.SSLCertVerificationError as e:
        result["error"] = f"CERT_ERR: {str(e)[:60]}"
    except ssl.SSLError as e:
        result["error"] = f"SSL: {str(e)[:60]}"
    except socket.timeout:
        result["error"] = "TIMEOUT"
    except ConnectionRefusedError:
        result["error"] = "PORT_CLOSED"
    except Exception as e:
        result["error"] = str(e)[:60]

    return result


def test_sni_fronting(host: str, fronting_host: str, port: int = 443) -> dict:
    """
    SNI Fronting: connecte via 'host' mais envoie SNI = 'fronting_host'
    Utile pour détecter si le CDN accepte un SNI différent du host
    """
    start = time.time()
    result = {
        "connect_host": host,
        "sni_sent": fronting_host,
        "port": port,
        "success": False,
        "tls_version": None,
        "cipher": None,
        "cert_cn": None,
        "latency_ms": None,
        "error": None,
        "fronting_possible": False,
    }

    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # bypass pour test fronting

        with socket.create_connection((host, port), timeout=TIMEOUT) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=fronting_host) as tls_sock:
                latency = round((time.time() - start) * 1000, 2)
                result["latency_ms"] = latency
                result["success"] = True
                result["tls_version"] = tls_sock.version()
                result["cipher"] = tls_sock.cipher()[0]

                cert = tls_sock.getpeercert(binary_form=False)
                if cert:
                    for field in cert.get("subject", []):
                        for key, val in field:
                            if key == "commonName":
                                result["cert_cn"] = val

                # Si cert CN != fronting_host => fronting possible
                if result["cert_cn"] and fronting_host not in (result["cert_cn"] or ""):
                    result["fronting_possible"] = True

    except Exception as e:
        result["error"] = str(e)[:60]

    return result


def resolve_host(host: str) -> dict:
    """Résolution DNS du host"""
    try:
        start = time.time()
        ip = socket.gethostbyname(host)
        latency = round((time.time() - start) * 1000, 2)
        return {"ip": ip, "latency_ms": latency, "error": None}
    except Exception as e:
        return {"ip": None, "latency_ms": None, "error": str(e)}


# ═══════════════════════════════════════════════════════
#  DISPLAY FUNCTIONS
# ═══════════════════════════════════════════════════════

def display_banner():
    console.print(BANNER)
    console.print(Rule(style="cyan"))


def display_dns_result(host: str, dns: dict):
    if dns["ip"]:
        console.print(Panel(
            f"[bold green]✔[/bold green] [white]{host}[/white]  →  [bold cyan]{dns['ip']}[/bold cyan]  "
            f"[dim]({dns['latency_ms']} ms)[/dim]",
            title="[bold magenta]◆ DNS RESOLUTION[/bold magenta]",
            border_style="cyan"
        ))
    else:
        console.print(Panel(
            f"[bold red]✘[/bold red] [white]{host}[/white]  →  [red]FAILED[/red]: {dns['error']}",
            title="[bold magenta]◆ DNS RESOLUTION[/bold magenta]",
            border_style="red"
        ))


def display_port_scan(host: str, port_results: dict):
    table = Table(
        title="[bold magenta]◆ PORT SCAN[/bold magenta]",
        box=box.SIMPLE_HEAVY,
        border_style="cyan",
        header_style="bold cyan",
        show_lines=False,
    )
    table.add_column("PORT", style="white", width=8)
    table.add_column("SERVICE", style="dim", width=10)
    table.add_column("STATUS", width=12)
    table.add_column("LATENCY", style="yellow", width=12)
    table.add_column("NOTE", style="dim")

    port_names = {
        80: "HTTP", 443: "HTTPS", 8080: "HTTP-ALT",
        8000: "DEV", 8443: "HTTPS-ALT", 8444: "HTTPS",
        9443: "HTTPS", 8081: "HTTP", 8888: "HTTP"
    }

    for port, res in port_results.items():
        service = port_names.get(port, "?")
        if res["open"]:
            status = "[bold green]● OPEN[/bold green]"
            latency = f"{res['latency_ms']} ms"
            note = "[green]✔ reachable[/green]"
        else:
            status = "[bold red]○ CLOSED[/bold red]"
            latency = "-"
            note = f"[red]{res['error']}[/red]"
        table.add_row(str(port), service, status, latency, note)

    console.print(table)


def display_sni_results(results: list):
    table = Table(
        title="[bold magenta]◆ SNI TLS HANDSHAKE RESULTS[/bold magenta]",
        box=box.SIMPLE_HEAVY,
        border_style="cyan",
        header_style="bold cyan",
        show_lines=True,
    )
    table.add_column("PORT", style="white", width=6)
    table.add_column("SNI NAME", style="cyan", width=22)
    table.add_column("STATUS", width=12)
    table.add_column("TLS", style="yellow", width=8)
    table.add_column("CIPHER", style="dim", width=28)
    table.add_column("LATENCY", style="yellow", width=10)
    table.add_column("CERT CN", style="white", width=24)
    table.add_column("MATCH", width=8)
    table.add_column("EXPIRY", style="dim", width=22)

    for r in results:
        if r["success"]:
            status = "[bold green]✔ OK[/bold green]"
            match = "[green]✔[/green]" if r["sni_match"] else "[yellow]~[/yellow]"
            latency = f"{r['latency_ms']} ms"
            tls = r["tls_version"] or "-"
            cipher = (r["cipher"] or "-")[:26]
            cert_cn = (r["cert_cn"] or "-")[:22]
            expiry = r["cert_expiry"] or "-"
        else:
            status = "[bold red]✘ FAIL[/bold red]"
            match = "[dim]-[/dim]"
            latency = "-"
            tls = "-"
            cipher = f"[red]{r['error'][:24]}[/red]"
            cert_cn = "-"
            expiry = "-"

        table.add_row(
            str(r["port"]),
            r["sni_name"][:20],
            status, tls, cipher, latency,
            cert_cn, match, expiry
        )

    console.print(table)


def display_fronting_result(results: list):
    table = Table(
        title="[bold magenta]◆ SNI FRONTING / BYPASS DETECTION[/bold magenta]",
        box=box.SIMPLE_HEAVY,
        border_style="cyan",
        header_style="bold cyan",
    )
    table.add_column("CONNECT HOST", style="white", width=22)
    table.add_column("SNI SENT", style="cyan", width=22)
    table.add_column("PORT", width=6)
    table.add_column("STATUS", width=12)
    table.add_column("CERT CN", style="dim", width=24)
    table.add_column("FRONTING?", width=12)
    table.add_column("LATENCY", style="yellow", width=10)

    for r in results:
        if r["success"]:
            status = "[green]✔ OK[/green]"
            fronting = "[bold yellow]⚡ POSSIBLE[/bold yellow]" if r["fronting_possible"] else "[dim]NO[/dim]"
            cert_cn = r["cert_cn"] or "-"
            latency = f"{r['latency_ms']} ms"
        else:
            status = "[red]✘ FAIL[/red]"
            fronting = "[dim]-[/dim]"
            cert_cn = f"[red]{r['error'][:20]}[/red]"
            latency = "-"

        table.add_row(
            r["connect_host"][:20],
            r["sni_sent"][:20],
            str(r["port"]),
            status,
            cert_cn[:22],
            fronting,
            latency
        )

    console.print(table)


def display_cert_detail(result: dict):
    if not result["success"]:
        return
    console.print(Panel(
        f"[bold cyan]CN:[/bold cyan]     {result.get('cert_cn', 'N/A')}\n"
        f"[bold cyan]SAN:[/bold cyan]    {', '.join(result.get('cert_san', [])) or 'N/A'}\n"
        f"[bold cyan]ISSUER:[/bold cyan] {result.get('cert_issuer', 'N/A')}\n"
        f"[bold cyan]EXPIRY:[/bold cyan] {result.get('cert_expiry', 'N/A')}\n"
        f"[bold cyan]TLS:[/bold cyan]    {result.get('tls_version', 'N/A')}\n"
        f"[bold cyan]CIPHER:[/bold cyan] {result.get('cipher', 'N/A')}",
        title="[bold magenta]◆ CERTIFICATE DETAIL (port 443)[/bold magenta]",
        border_style="cyan"
    ))


# ═══════════════════════════════════════════════════════
#  MAIN RUNNER
# ═══════════════════════════════════════════════════════

def run_full_diagnostic(host: str, extra_sni: list = None, fronting_targets: list = None):
    display_banner()

    console.print(f"\n[bold white]TARGET:[/bold white] [bold cyan]{host}[/bold cyan]")
    console.print(f"[dim]{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} UTC[/dim]\n")

    # 1. DNS
    console.print(Rule("[bold cyan]1/4 DNS[/bold cyan]", style="cyan"))
    dns = resolve_host(host)
    display_dns_result(host, dns)

    # 2. PORT SCAN
    console.print(Rule("[bold cyan]2/4 PORT SCAN[/bold cyan]", style="cyan"))
    port_results = {}
    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"), BarColumn(), transient=True) as progress:
        task = progress.add_task(f"Scanning {len(ALL_PORTS)} ports...", total=len(ALL_PORTS))
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(check_port_open, host, p): p for p in ALL_PORTS}
            for future in as_completed(futures):
                port = futures[future]
                port_results[port] = future.result()
                progress.advance(task)

    display_port_scan(host, port_results)

    # 3. SNI HANDSHAKE
    console.print(Rule("[bold cyan]3/4 SNI TLS HANDSHAKE[/bold cyan]", style="cyan"))
    open_https_ports = [p for p in HTTPS_PORTS if port_results.get(p, {}).get("open")]
    if not open_https_ports:
        open_https_ports = HTTPS_PORTS  # essaie quand même

    sni_names = [host]
    if extra_sni:
        sni_names.extend(extra_sni)

    sni_tasks = [(port, sni) for port in open_https_ports for sni in sni_names]
    sni_results = []

    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"), transient=True) as progress:
        task = progress.add_task(f"Testing {len(sni_tasks)} SNI combinations...", total=len(sni_tasks))
        with ThreadPoolExecutor(max_workers=8) as executor:
            futures = {executor.submit(test_sni_handshake, host, port, sni): (port, sni)
                       for port, sni in sni_tasks}
            for future in as_completed(futures):
                sni_results.append(future.result())
                progress.advance(task)

    sni_results.sort(key=lambda x: (x["port"], x["sni_name"]))
    display_sni_results(sni_results)

    # Cert detail du premier succès sur 443
    best = next((r for r in sni_results if r["success"] and r["port"] == 443), None)
    if best:
        display_cert_detail(best)

    # 4. SNI FRONTING
    console.print(Rule("[bold cyan]4/4 SNI FRONTING / BYPASS[/bold cyan]", style="cyan"))
    fronting_results = []
    if fronting_targets:
        ft_tasks = [(host, ft) for ft in fronting_targets]
        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = [executor.submit(test_sni_fronting, host, ft) for ft in fronting_targets]
            for future in as_completed(futures):
                fronting_results.append(future.result())
    else:
        # Auto: teste SNI fronting avec www. prefix
        auto_targets = [f"www.{host}" if not host.startswith("www.") else host.replace("www.", "")]
        for ft in auto_targets:
            fronting_results.append(test_sni_fronting(host, ft))

    display_fronting_result(fronting_results)

    # SUMMARY
    console.print(Rule(style="cyan"))
    open_ports = sum(1 for r in port_results.values() if r["open"])
    sni_ok = sum(1 for r in sni_results if r["success"])
    fronting_detected = sum(1 for r in fronting_results if r.get("fronting_possible"))

    console.print(Panel(
        f"[bold green]Ports ouverts:[/bold green]   {open_ports}/{len(ALL_PORTS)}\n"
        f"[bold green]SNI succès:[/bold green]      {sni_ok}/{len(sni_results)}\n"
        f"[bold yellow]Fronting détecté:[/bold yellow] {fronting_detected}/{len(fronting_results)}",
        title="[bold magenta]◆ RÉSUMÉ DIAGNOSTIC[/bold magenta]",
        border_style="magenta"
    ))
    console.print()


# ═══════════════════════════════════════════════════════
#  HTTP METHOD CHECKER MODULE
# ═══════════════════════════════════════════════════════

HTTP_METHODS = {
    'STANDARD': ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH', 'TRACE', 'CONNECT'],
    'WEBDAV':   ['PROPFIND', 'PROPPATCH', 'MKCOL', 'LOCK', 'UNLOCK', 'ORDERPATCH', 'REPORT', 'SEARCH'],
    'EXTENDED': ['MKCALENDAR', 'ACL', 'COPY', 'MOVE', 'VERSION-CONTROL', 'BIND', 'UNBIND', 'REBIND'],
    'CUSTOM':   ['PURGE', 'LINK', 'UNLINK', 'WRAPPED', 'SUBSCRIBE', 'UNSUBSCRIBE', 'NOTIFY', 'POLL'],
}

ALL_HTTP_METHODS = [m for methods in HTTP_METHODS.values() for m in methods]

WORLD_PORTS = {
    'HTTP':  [80, 8080, 8000, 8008, 8081, 8888, 9000],
    'HTTPS': [443, 8443, 8444, 9443],
    'PROXY': [3128, 8118, 8123],
    'DNS':   [53, 5353],
    'EMAIL': [25, 110, 143, 465, 587, 993, 995],
    'FTP':   [21, 2121],
    'SSH':   [22, 2222],
    'VPN':   [1194, 1723, 1701, 500, 4500],
}

ALL_WORLD_PORTS = list(dict.fromkeys([p for ports in WORLD_PORTS.values() for p in ports]))

# Codes réponse considérés "actifs" (le serveur a répondu)
ACTIVE_CODES = {200, 201, 204, 206, 301, 302, 303, 307, 308, 400, 401, 403, 404, 405, 500, 501, 502, 503}


def http_method_probe(host: str, port: int, method: str, use_tls: bool, timeout: int = 6) -> dict:
    """
    Envoie une requête HTTP brute avec la méthode donnée.
    Retourne le code de statut et les headers clés.
    """
    result = {
        "host": host,
        "port": port,
        "method": method,
        "use_tls": use_tls,
        "status_code": None,
        "server": None,
        "allow": None,
        "content_type": None,
        "latency_ms": None,
        "error": None,
        "active": False,
    }

    request = (
        f"{method} / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: Mozilla/5.0 (compatible; FuryProbe/1.0)\r\n"
        f"Accept: */*\r\n"
        f"Connection: close\r\n\r\n"
    )

    start = time.time()
    try:
        raw_sock = socket.create_connection((host, port), timeout=timeout)

        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock

        sock.sendall(request.encode("utf-8"))

        response = b""
        sock.settimeout(timeout)
        while True:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
                # On ne lit que les headers (jusqu'à \r\n\r\n)
                if b"\r\n\r\n" in response:
                    break
            except socket.timeout:
                break

        sock.close()
        latency = round((time.time() - start) * 1000, 2)
        result["latency_ms"] = latency

        if response:
            header_part = response.split(b"\r\n\r\n")[0].decode("utf-8", errors="replace")
            lines = header_part.split("\r\n")

            # Status line
            if lines:
                parts = lines[0].split(" ", 2)
                if len(parts) >= 2:
                    try:
                        result["status_code"] = int(parts[1])
                        result["active"] = result["status_code"] in ACTIVE_CODES
                    except ValueError:
                        pass

            # Headers
            for line in lines[1:]:
                low = line.lower()
                if low.startswith("server:"):
                    result["server"] = line.split(":", 1)[1].strip()[:40]
                elif low.startswith("allow:"):
                    result["allow"] = line.split(":", 1)[1].strip()[:60]
                elif low.startswith("content-type:"):
                    result["content_type"] = line.split(":", 1)[1].strip()[:40]
        else:
            result["error"] = "NO_RESPONSE"

    except socket.timeout:
        result["error"] = "TIMEOUT"
    except ConnectionRefusedError:
        result["error"] = "REFUSED"
    except ssl.SSLError as e:
        result["error"] = f"SSL:{str(e)[:30]}"
    except Exception as e:
        result["error"] = str(e)[:40]

    return result


def status_color(code) -> str:
    if code is None:
        return "[dim]-[/dim]"
    if 200 <= code < 300:
        return f"[bold green]{code}[/bold green]"
    if 300 <= code < 400:
        return f"[bold cyan]{code}[/bold cyan]"
    if code == 401 or code == 403:
        return f"[bold yellow]{code}[/bold yellow]"
    if code == 404:
        return f"[dim]{code}[/dim]"
    if code == 405:
        return f"[yellow]{code}[/yellow]"
    if code >= 500:
        return f"[bold red]{code}[/bold red]"
    return f"[white]{code}[/white]"


def run_http_method_checker(host: str, fast_mode: bool = False):
    """
    Module principal : scan tous les ports du monde,
    puis teste toutes les méthodes HTTP sur les ports ouverts.
    """
    display_banner()
    console.print(f"\n[bold white]TARGET:[/bold white] [bold cyan]{host}[/bold cyan]  "
                  f"[bold magenta]◆ HTTP METHOD CHECKER[/bold magenta]")
    console.print(f"[dim]{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/dim]\n")

    # ── 1. DNS
    console.print(Rule("[bold cyan]1/3 DNS RESOLUTION[/bold cyan]", style="cyan"))
    dns = resolve_host(host)
    display_dns_result(host, dns)

    # ── 2. PORT SCAN complet
    console.print(Rule("[bold cyan]2/3 PORT SCAN (WORLD PORTS)[/bold cyan]", style="cyan"))

    port_results = {}
    total_ports = len(ALL_WORLD_PORTS)

    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"), BarColumn(),
                  TextColumn("[progress.percentage]{task.percentage:>3.0f}%"), transient=True) as progress:
        task = progress.add_task(f"Scanning {total_ports} ports...", total=total_ports)
        with ThreadPoolExecutor(max_workers=30) as executor:
            futures = {executor.submit(check_port_open, host, p, 3): p for p in ALL_WORLD_PORTS}
            for future in as_completed(futures):
                p = futures[future]
                port_results[p] = future.result()
                progress.advance(task)

    # Tableau ports par catégorie
    port_table = Table(
        title="[bold magenta]◆ WORLD PORTS STATUS[/bold magenta]",
        box=box.SIMPLE_HEAVY, border_style="cyan", header_style="bold cyan"
    )
    port_table.add_column("CATÉGORIE", style="magenta", width=8)
    port_table.add_column("PORT", style="white", width=6)
    port_table.add_column("STATUS", width=12)
    port_table.add_column("LATENCY", style="yellow", width=10)
    port_table.add_column("ERROR", style="dim")

    for category, ports in WORLD_PORTS.items():
        for i, p in enumerate(ports):
            res = port_results.get(p, {})
            cat_label = category if i == 0 else ""
            if res.get("open"):
                status = "[bold green]● OPEN[/bold green]"
                latency = f"{res['latency_ms']} ms"
                error = ""
            else:
                status = "[red]○ CLOSED[/red]"
                latency = "-"
                error = res.get("error", "")
            port_table.add_row(cat_label, str(p), status, latency, error)

    console.print(port_table)

    open_ports = [p for p, r in port_results.items() if r.get("open")]
    console.print(f"\n[bold green]✔ {len(open_ports)} ports ouverts:[/bold green] "
                  f"[cyan]{', '.join(map(str, sorted(open_ports)))}[/cyan]\n")

    if not open_ports:
        console.print("[bold red]Aucun port ouvert — arrêt du scan.[/bold red]")
        return

    # ── 3. HTTP METHOD SCAN sur ports ouverts
    console.print(Rule("[bold cyan]3/3 HTTP METHOD SCAN[/bold cyan]", style="cyan"))

    # Détermine TLS par port
    tls_ports = set(WORLD_PORTS['HTTPS'])

    methods_to_test = ALL_HTTP_METHODS
    if fast_mode:
        methods_to_test = HTTP_METHODS['STANDARD']  # seulement standard en mode rapide

    tasks = []
    for port in open_ports:
        use_tls = port in tls_ports
        for method in methods_to_test:
            tasks.append((port, method, use_tls))

    console.print(f"[dim]Testing {len(tasks)} combinaisons "
                  f"({len(open_ports)} ports × {len(methods_to_test)} méthodes)...[/dim]\n")

    all_results = []
    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  BarColumn(), TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                  transient=True) as progress:
        task_id = progress.add_task("Probing...", total=len(tasks))
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = {
                executor.submit(http_method_probe, host, port, method, use_tls): (port, method)
                for port, method, use_tls in tasks
            }
            for future in as_completed(futures):
                all_results.append(future.result())
                progress.advance(task_id)

    # ── Affichage par port
    active_results = [r for r in all_results if r["active"]]
    all_results.sort(key=lambda x: (x["port"], x["method"]))

    # Table complète
    full_table = Table(
        title="[bold magenta]◆ RÉSULTATS COMPLETS — MÉTHODES × PORTS[/bold magenta]",
        box=box.SIMPLE_HEAVY, border_style="cyan", header_style="bold cyan",
        show_lines=False
    )
    full_table.add_column("PORT", style="white", width=6)
    full_table.add_column("TLS", width=5)
    full_table.add_column("CATÉGORIE", style="magenta", width=10)
    full_table.add_column("MÉTHODE", style="cyan", width=16)
    full_table.add_column("STATUS", width=8)
    full_table.add_column("LATENCY", style="yellow", width=10)
    full_table.add_column("SERVER", style="dim", width=20)
    full_table.add_column("ALLOW", style="dim", width=28)

    method_category = {}
    for cat, methods in HTTP_METHODS.items():
        for m in methods:
            method_category[m] = cat

    for r in all_results:
        if r["status_code"] is None and not r["active"]:
            continue  # Skip non-répondants pour la table complète
        tls_label = "[cyan]TLS[/cyan]" if r["use_tls"] else "[dim]NO[/dim]"
        cat = method_category.get(r["method"], "?")
        full_table.add_row(
            str(r["port"]),
            tls_label,
            cat,
            r["method"],
            status_color(r["status_code"]),
            f"{r['latency_ms']} ms" if r["latency_ms"] else "-",
            r["server"] or "-",
            r["allow"] or "-",
        )

    console.print(full_table)

    # ── Table des combinaisons actives (résumé)
    if active_results:
        active_results.sort(key=lambda x: (x["status_code"] or 999, x["port"]))

        active_table = Table(
            title="[bold green]◆ COMBINAISONS ACTIVES — RÉPONSES SERVEUR DÉTECTÉES[/bold green]",
            box=box.HEAVY, border_style="green", header_style="bold green",
            show_lines=True
        )
        active_table.add_column("PORT", style="white", width=6)
        active_table.add_column("TLS", width=5)
        active_table.add_column("MÉTHODE", style="bold cyan", width=16)
        active_table.add_column("STATUS", width=8)
        active_table.add_column("LATENCY", style="yellow", width=10)
        active_table.add_column("SERVER", style="white", width=22)
        active_table.add_column("CONTENT-TYPE", style="dim", width=28)
        active_table.add_column("ALLOW HEADER", style="dim", width=30)

        for r in active_results:
            tls_label = "[cyan]TLS[/cyan]" if r["use_tls"] else "[dim]NO[/dim]"
            active_table.add_row(
                str(r["port"]),
                tls_label,
                r["method"],
                status_color(r["status_code"]),
                f"{r['latency_ms']} ms" if r["latency_ms"] else "-",
                r["server"] or "-",
                r["content_type"] or "-",
                r["allow"] or "-",
            )

        console.print(active_table)

    # ── SUMMARY FINAL
    console.print(Rule(style="cyan"))

    # Stats par méthode
    method_stats = {}
    for r in active_results:
        m = r["method"]
        if m not in method_stats:
            method_stats[m] = []
        method_stats[m].append(r["status_code"])

    # Stats par port
    port_stats = {}
    for r in active_results:
        p = r["port"]
        if p not in port_stats:
            port_stats[p] = 0
        port_stats[p] += 1

    summary_lines = [
        f"[bold cyan]Ports scannés:[/bold cyan]    {total_ports}",
        f"[bold green]Ports ouverts:[/bold green]    {len(open_ports)}",
        f"[bold cyan]Méthodes testées:[/bold cyan] {len(methods_to_test)}",
        f"[bold cyan]Combinaisons:[/bold cyan]     {len(tasks)}",
        f"[bold green]Actives:[/bold green]          {len(active_results)}",
        "",
    ]

    if method_stats:
        summary_lines.append("[bold magenta]Méthodes qui répondent:[/bold magenta]")
        for m, codes in sorted(method_stats.items()):
            codes_str = ", ".join(map(str, sorted(set(codes))))
            summary_lines.append(f"  [cyan]{m:<18}[/cyan] → codes [{codes_str}]")

    if port_stats:
        summary_lines.append("")
        summary_lines.append("[bold magenta]Ports les plus actifs:[/bold magenta]")
        for p, count in sorted(port_stats.items(), key=lambda x: -x[1]):
            cat = next((c for c, ps in WORLD_PORTS.items() if p in ps), "?")
            summary_lines.append(f"  [white]:{p:<6}[/white] ({cat}) → [green]{count} méthodes actives[/green]")

    console.print(Panel(
        "\n".join(summary_lines),
        title="[bold magenta]◆ RÉSUMÉ HTTP METHOD CHECKER[/bold magenta]",
        border_style="magenta"
    ))
    console.print()


# ═══════════════════════════════════════════════════════
#  SECURITY AUDIT MODULE (Responsible Disclosure)
# ═══════════════════════════════════════════════════════

SECURITY_HEADERS = [
    ("Strict-Transport-Security", "HSTS",        "CRITIQUE",  "Force HTTPS — manquant = downgrade possible"),
    ("Content-Security-Policy",   "CSP",         "HAUTE",     "Prévient XSS et injection de contenu"),
    ("X-Frame-Options",           "Clickjacking","MOYENNE",   "Prévient l'embedding malveillant en iframe"),
    ("X-Content-Type-Options",    "MIME Sniff",  "MOYENNE",   "Empêche le MIME sniffing par le navigateur"),
    ("Referrer-Policy",           "Referrer",    "FAIBLE",    "Contrôle les infos envoyées dans Referer"),
    ("Permissions-Policy",        "Permissions", "FAIBLE",    "Limite l'accès aux APIs navigateur"),
    ("X-XSS-Protection",          "XSS Filter",  "INFO",      "Ancien header — indique config sécurité"),
    ("Cache-Control",             "Cache",       "INFO",      "Contrôle la mise en cache des réponses"),
    ("Server",                    "Server Leak", "INFO",      "Révèle la technologie serveur"),
    ("X-Powered-By",              "Tech Leak",   "INFO",      "Révèle le framework/langage backend"),
]

DANGEROUS_METHODS = ["TRACE", "PUT", "DELETE", "CONNECT", "PROPFIND", "MKCOL"]

WEAK_TLS = ["TLSv1", "TLSv1.1", "SSLv2", "SSLv3"]

WEAK_CIPHERS_KEYWORDS = ["RC4", "DES", "MD5", "NULL", "EXPORT", "anon"]

SEVERITY_COLOR = {
    "CRITIQUE": "[bold red]",
    "HAUTE":    "[bold yellow]",
    "MOYENNE":  "[yellow]",
    "FAIBLE":   "[cyan]",
    "INFO":     "[dim]",
    "OK":       "[bold green]",
}


def fetch_headers(host: str, port: int, use_tls: bool, timeout: int = 8) -> dict:
    """Récupère les headers HTTP d'un host via socket brut"""
    request = (
        f"GET / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: Mozilla/5.0 (compatible; SecurityAudit/1.0)\r\n"
        f"Accept: */*\r\n"
        f"Connection: close\r\n\r\n"
    )
    try:
        raw_sock = socket.create_connection((host, port), timeout=timeout)
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock

        sock.sendall(request.encode())
        response = b""
        sock.settimeout(timeout)
        while True:
            chunk = sock.recv(4096)
            if not chunk or b"\r\n\r\n" in response:
                break
            response += chunk
        response += chunk if chunk else b""
        sock.close()

        header_raw = response.split(b"\r\n\r\n")[0].decode("utf-8", errors="replace")
        lines = header_raw.split("\r\n")
        headers = {}
        status_code = None

        if lines:
            parts = lines[0].split(" ", 2)
            if len(parts) >= 2:
                try:
                    status_code = int(parts[1])
                except ValueError:
                    pass

        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        return {"headers": headers, "status_code": status_code, "error": None}

    except Exception as e:
        return {"headers": {}, "status_code": None, "error": str(e)[:50]}


def audit_tls_cert(host: str, port: int = 443) -> list:
    """Vérifie la qualité du certificat et de la config TLS"""
    findings = []
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((host, port), timeout=8) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                version = tls.version()
                cipher  = tls.cipher()
                cert    = tls.getpeercert()

                # TLS version faible
                if version in WEAK_TLS:
                    findings.append({
                        "check":    "TLS Version faible",
                        "severity": "CRITIQUE",
                        "detail":   f"Version détectée: {version} — vulnérable (POODLE, BEAST)",
                        "ref":      "CVE-2014-3566 / RFC 8996"
                    })
                else:
                    findings.append({
                        "check":    "TLS Version",
                        "severity": "OK",
                        "detail":   f"{version} — acceptable",
                        "ref":      ""
                    })

                # Cipher faible
                cipher_name = cipher[0] if cipher else ""
                weak = any(k in cipher_name.upper() for k in WEAK_CIPHERS_KEYWORDS)
                if weak:
                    findings.append({
                        "check":    "Cipher faible",
                        "severity": "HAUTE",
                        "detail":   f"{cipher_name} — algorithme obsolète",
                        "ref":      "NIST SP 800-52r2"
                    })
                else:
                    findings.append({
                        "check":    "Cipher suite",
                        "severity": "OK",
                        "detail":   cipher_name,
                        "ref":      ""
                    })

                # Cert expiré
                if cert:
                    not_after = cert.get("notAfter", "")
                    if not_after:
                        try:
                            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            now = datetime.utcnow()
                            days_left = (expiry - now).days
                            if days_left < 0:
                                findings.append({
                                    "check":    "Certificat EXPIRÉ",
                                    "severity": "CRITIQUE",
                                    "detail":   f"Expiré depuis {abs(days_left)} jours",
                                    "ref":      "RFC 5280"
                                })
                            elif days_left < 30:
                                findings.append({
                                    "check":    "Certificat expire bientôt",
                                    "severity": "HAUTE",
                                    "detail":   f"Expire dans {days_left} jours",
                                    "ref":      "RFC 5280"
                                })
                            else:
                                findings.append({
                                    "check":    "Certificat validité",
                                    "severity": "OK",
                                    "detail":   f"Valide encore {days_left} jours",
                                    "ref":      ""
                                })
                        except Exception:
                            pass

    except Exception as e:
        findings.append({
            "check":    "TLS inaccessible",
            "severity": "INFO",
            "detail":   str(e)[:60],
            "ref":      ""
        })

    return findings


def audit_http_redirect(host: str) -> dict:
    """Vérifie si HTTP redirige bien vers HTTPS"""
    res = http_method_probe(host, 80, "GET", use_tls=False, timeout=6)
    finding = {"check": "HTTP→HTTPS redirect", "severity": "OK", "detail": "", "ref": ""}

    if res["status_code"] in (301, 302, 307, 308):
        finding["detail"] = f"Redirection détectée (HTTP {res['status_code']}) ✔"
    elif res["status_code"] is None:
        finding["severity"] = "INFO"
        finding["detail"]   = "Port 80 fermé — pas de HTTP"
    else:
        finding["severity"] = "MOYENNE"
        finding["detail"]   = f"Port 80 répond {res['status_code']} sans redirection HTTPS"
        finding["ref"]      = "HSTS Preload / RFC 6797"

    return finding


def run_security_audit(host: str):
    """Module principal Security Audit"""
    display_banner()
    console.print(f"\n[bold white]TARGET:[/bold white] [bold cyan]{host}[/bold cyan]  "
                  f"[bold red]◆ SECURITY AUDIT — RESPONSIBLE DISCLOSURE[/bold red]")
    console.print(f"[dim]{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} UTC[/dim]\n")
    console.print(Panel(
        "[dim]Cet outil effectue une reconnaissance passive uniquement.\n"
        "Les résultats sont destinés au signalement responsable (bug bounty / disclosure).\n"
        "Aucune exploitation n'est réalisée.[/dim]",
        border_style="dim", box=box.SIMPLE
    ))

    all_findings = []

    # ── 1. TLS / CERT
    console.print(Rule("[bold cyan]1/4 AUDIT TLS & CERTIFICAT[/bold cyan]", style="cyan"))
    with Progress(SpinnerColumn(), TextColumn("[cyan]Analyse TLS..."), transient=True) as p:
        p.add_task("", total=None)
        tls_findings = audit_tls_cert(host, 443)

    all_findings.extend(tls_findings)
    tls_table = Table(box=box.SIMPLE_HEAVY, border_style="cyan", header_style="bold cyan")
    tls_table.add_column("CHECK", style="white", width=28)
    tls_table.add_column("SÉVÉRITÉ", width=10)
    tls_table.add_column("DÉTAIL", width=50)
    tls_table.add_column("RÉFÉRENCE", style="dim", width=22)

    for f in tls_findings:
        sev = f["severity"]
        col = SEVERITY_COLOR.get(sev, "")
        tls_table.add_row(
            f["check"],
            f"{col}{sev}[/]",
            f["detail"],
            f["ref"]
        )
    console.print(tls_table)

    # ── 2. SECURITY HEADERS
    console.print(Rule("[bold cyan]2/4 SECURITY HEADERS[/bold cyan]", style="cyan"))

    # Essaie HTTPS d'abord, puis HTTP
    with Progress(SpinnerColumn(), TextColumn("[cyan]Récupération des headers..."), transient=True) as p:
        p.add_task("", total=None)
        hr = fetch_headers(host, 443, use_tls=True)
        if hr["error"] or not hr["headers"]:
            hr = fetch_headers(host, 80, use_tls=False)

    headers = hr["headers"]
    proto   = "HTTPS:443" if hr.get("error") is None else "HTTP:80"

    header_findings = []
    for header_name, label, severity, desc in SECURITY_HEADERS:
        present = header_name.lower() in headers
        val     = headers.get(header_name.lower(), "")

        # Cas spéciaux — leak d'info = présence est le problème
        if header_name in ("Server", "X-Powered-By"):
            if present and val:
                header_findings.append({
                    "check":    f"{label} exposé",
                    "severity": severity,
                    "detail":   f'Valeur: "{val}" — révèle la stack technique',
                    "ref":      "OWASP A05:2021"
                })
                all_findings.append(header_findings[-1])
            else:
                header_findings.append({
                    "check":    f"{label}",
                    "severity": "OK",
                    "detail":   "Header absent (bonne pratique)",
                    "ref":      ""
                })
        else:
            if not present:
                header_findings.append({
                    "check":    f"{label} manquant",
                    "severity": severity,
                    "detail":   desc,
                    "ref":      "OWASP Security Headers"
                })
                all_findings.append(header_findings[-1])
            else:
                header_findings.append({
                    "check":    f"{label}",
                    "severity": "OK",
                    "detail":   val[:60] if val else "Présent",
                    "ref":      ""
                })

    h_table = Table(box=box.SIMPLE_HEAVY, border_style="cyan", header_style="bold cyan",
                    title=f"[dim]Source: {proto} — HTTP {hr.get('status_code', '?')}[/dim]")
    h_table.add_column("HEADER", style="white", width=22)
    h_table.add_column("SÉVÉRITÉ", width=10)
    h_table.add_column("DÉTAIL", width=55)

    for f in header_findings:
        sev = f["severity"]
        col = SEVERITY_COLOR.get(sev, "")
        h_table.add_row(f["check"], f"{col}{sev}[/]", f["detail"])

    console.print(h_table)

    # ── 3. MÉTHODES DANGEREUSES
    console.print(Rule("[bold cyan]3/4 MÉTHODES HTTP DANGEREUSES[/bold cyan]", style="cyan"))

    method_findings = []
    port_to_test = 443
    use_tls_m    = True
    open_check   = check_port_open(host, 443, 4)
    if not open_check["open"]:
        port_to_test = 80
        use_tls_m    = False

    with Progress(SpinnerColumn(), TextColumn("[cyan]Test méthodes dangereuses..."), transient=True) as p:
        task = p.add_task("", total=len(DANGEROUS_METHODS))
        dm_results = []
        with ThreadPoolExecutor(max_workers=6) as executor:
            futs = {executor.submit(http_method_probe, host, port_to_test, m, use_tls_m): m
                    for m in DANGEROUS_METHODS}
            for fut in as_completed(futs):
                dm_results.append(fut.result())
                p.advance(task)

    dm_table = Table(box=box.SIMPLE_HEAVY, border_style="cyan", header_style="bold cyan")
    dm_table.add_column("MÉTHODE", style="cyan", width=16)
    dm_table.add_column("CODE", width=8)
    dm_table.add_column("SÉVÉRITÉ", width=10)
    dm_table.add_column("DÉTAIL", width=50)

    for r in sorted(dm_results, key=lambda x: x["method"]):
        code = r["status_code"]
        method = r["method"]

        if code in (200, 201, 204):
            sev     = "CRITIQUE"
            detail  = f"Méthode {method} acceptée (code {code}) — risque élevé"
            finding = {"check": f"{method} activé", "severity": sev, "detail": detail, "ref": "OWASP A01:2021"}
            all_findings.append(finding)
        elif code == 405:
            sev    = "OK"
            detail = "Méthode refusée par le serveur ✔"
        elif code in (401, 403):
            sev    = "FAIBLE"
            detail = f"Méthode accessible mais protégée ({code})"
        elif code is None:
            sev    = "INFO"
            detail = r.get("error", "Pas de réponse")
        else:
            sev    = "INFO"
            detail = f"Code {code}"

        col = SEVERITY_COLOR.get(sev, "")
        dm_table.add_row(method, str(code) if code else "-", f"{col}{sev}[/]", detail)

    console.print(dm_table)

    # ── 4. HTTP → HTTPS REDIRECT
    console.print(Rule("[bold cyan]4/4 HTTP → HTTPS REDIRECT[/bold cyan]", style="cyan"))
    with Progress(SpinnerColumn(), TextColumn("[cyan]Test redirection..."), transient=True) as p:
        p.add_task("", total=None)
        redirect_finding = audit_http_redirect(host)

    r_table = Table(box=box.SIMPLE_HEAVY, border_style="cyan", header_style="bold cyan")
    r_table.add_column("CHECK", style="white", width=28)
    r_table.add_column("SÉVÉRITÉ", width=10)
    r_table.add_column("DÉTAIL", width=55)
    sev = redirect_finding["severity"]
    col = SEVERITY_COLOR.get(sev, "")
    r_table.add_row(redirect_finding["check"], f"{col}{sev}[/]", redirect_finding["detail"])
    console.print(r_table)
    if sev != "OK":
        all_findings.append(redirect_finding)

    # ── RAPPORT FINAL
    console.print(Rule("[bold red]◆ RAPPORT SECURITY AUDIT[/bold red]", style="red"))

    critiques = [f for f in all_findings if f["severity"] == "CRITIQUE"]
    hautes    = [f for f in all_findings if f["severity"] == "HAUTE"]
    moyennes  = [f for f in all_findings if f["severity"] == "MOYENNE"]
    faibles   = [f for f in all_findings if f["severity"] == "FAIBLE"]

    score_color = "bold green"
    if critiques:
        score_color = "bold red"
    elif hautes:
        score_color = "bold yellow"
    elif moyennes:
        score_color = "yellow"

    report_lines = [
        f"[bold red]CRITIQUE:[/bold red]  {len(critiques)} vulnérabilité(s)",
        f"[bold yellow]HAUTE:[/bold yellow]     {len(hautes)} problème(s)",
        f"[yellow]MOYENNE:[/yellow]   {len(moyennes)} avertissement(s)",
        f"[cyan]FAIBLE:[/cyan]    {len(faibles)} observation(s)",
        "",
    ]

    if critiques or hautes:
        report_lines.append("[bold white]À signaler en priorité:[/bold white]")
        for f in critiques + hautes:
            report_lines.append(
                f"  [bold red]▶[/bold red] [white]{f['check']}[/white] — {f['detail']}"
                + (f" [{f['ref']}]" if f.get('ref') else "")
            )
        report_lines.append("")

    report_lines += [
        "[dim]Plateformes de signalement:[/dim]",
        "[dim]  • HackerOne   : hackerone.com[/dim]",
        "[dim]  • Bugcrowd    : bugcrowd.com[/dim]",
        "[dim]  • OpenBugBounty: openbugbounty.org[/dim]",
        "[dim]  • Email direct: security@ ou abuse@ du domaine[/dim]",
    ]

    console.print(Panel(
        "\n".join(report_lines),
        title="[bold red]◆ RÉSULTATS À SIGNALER[/bold red]",
        border_style="red"
    ))
    console.print()


# ═══════════════════════════════════════════════════════
#  PAGE À PROPOS
# ═══════════════════════════════════════════════════════

def show_about():
    display_banner()
    console.print(Panel(
        "\n"
        "[bold yellow]  ⚡ SOLITAIRE HACK 🇨🇮[/bold yellow]\n"
        "[dim]  ─────────────────────────────────────[/dim]\n"
        "  [bold white]Créateur & Développeur[/bold white]\n"
        "  [cyan]FURY DIAGNOSTIC TOOL[/cyan]\n\n"
        "  [bold white]WhatsApp :[/bold white]  [green]+2250100150593[/green]\n"
        "  [bold white]Groupe   :[/bold white]  [cyan]⚡ TERMUX HACKERS AFRICA 🌍[/cyan]\n"
        "  [bold white]Pays     :[/bold white]  [white]Côte d'Ivoire 🇨🇮[/white]\n\n"
        "  [dim]─────────────────────────────────────[/dim]\n"
        "  [bold magenta]« Il est temps de devenir un vrai hacker »[/bold magenta]\n",
        title="[bold cyan]◆ À PROPOS[/bold cyan]",
        border_style="yellow",
        padding=(1, 4)
    ))

    console.print(Panel(
        "  [bold cyan]FURY DIAGNOSTIC TOOL[/bold cyan]  v2.0\n\n"
        "  [bold white]Modules :[/bold white]\n"
        "  [cyan]1.[/cyan] SNI Tester          — DNS · Ports · TLS · Cert · Fronting\n"
        "  [cyan]2.[/cyan] HTTP Method Checker  — 33 méthodes × 28 ports du monde\n"
        "  [cyan]3.[/cyan] HTTP Fast            — Scan rapide méthodes STANDARD\n"
        "  [cyan]4.[/cyan] Full Diagnostic      — SNI + HTTP complets\n"
        "  [cyan]5.[/cyan] Security Audit       — Détection failles · Responsible Disclosure\n\n"
        "  [bold white]Stack :[/bold white]\n"
        "  [dim]Python 3.8+ · rich · ssl · socket · ThreadPoolExecutor[/dim]\n\n"
        "  [bold white]Compatible :[/bold white]\n"
        "  [dim]Termux Android · Kali Linux · Ubuntu · Debian[/dim]\n\n"
        "  [bold white]Philosophie :[/bold white]\n"
        "  [dim]Reconnaissance passive uniquement.\n"
        "  Les findings sont destinés au signalement responsable (bug bounty).\n"
        "  Aucune exploitation. Aucun brute force. Aucune injection.[/dim]\n",
        title="[bold cyan]◆ L'OUTIL[/bold cyan]",
        border_style="cyan",
        padding=(1, 4)
    ))

    console.print(Panel(
        "  [bold white]Bug Bounty & Responsible Disclosure :[/bold white]\n"
        "  [green]•[/green] HackerOne      [cyan]hackerone.com[/cyan]\n"
        "  [green]•[/green] Bugcrowd       [cyan]bugcrowd.com[/cyan]\n"
        "  [green]•[/green] OpenBugBounty  [cyan]openbugbounty.org[/cyan]\n"
        "  [green]•[/green] YesWeHack      [cyan]yeswehack.com[/cyan]\n"
        "  [green]•[/green] Intigriti      [cyan]intigriti.com[/cyan]\n\n"
        "  [bold white]Rejoins la communauté :[/bold white]\n"
        "  [yellow]⚡ TERMUX HACKERS AFRICA 🌍[/yellow]\n"
        "  [dim]WhatsApp : +2250100150593[/dim]\n",
        title="[bold cyan]◆ COMMUNAUTÉ & RESSOURCES[/bold cyan]",
        border_style="magenta",
        padding=(1, 4)
    ))

    console.print(f"\n[dim]  Appuie sur Entrée pour retourner au menu...[/dim] ", end="")
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass


# ═══════════════════════════════════════════════════════
#  INTERACTIVE MENU
# ═══════════════════════════════════════════════════════

def prompt_input(label: str, placeholder: str = "") -> str:
    """Input stylisé avec prompt cyberpunk"""
    if placeholder:
        console.print(f"[dim]ex: {placeholder}[/dim]")
    console.print(f"[bold cyan]  ▶[/bold cyan] [bold white]{label}:[/bold white] ", end="")
    try:
        value = input().strip()
    except (EOFError, KeyboardInterrupt):
        console.print("\n[bold red]Annulé.[/bold red]")
        sys.exit(0)
    return value


def prompt_menu(title: str, options: list) -> int:
    """
    Affiche un menu numéroté et retourne l'index choisi (0-based).
    options = liste de (label, description)
    """
    console.print()
    console.print(Panel(
        "\n".join(
            f"  [bold cyan]{i+1}[/bold cyan]  [bold white]{label}[/bold white]  [dim]{desc}[/dim]"
            for i, (label, desc) in enumerate(options)
        ) + f"\n\n  [bold red]0[/bold red]  [white]Quitter[/white]",
        title=f"[bold magenta]{title}[/bold magenta]",
        border_style="cyan"
    ))

    while True:
        console.print(f"[bold cyan]  ▶[/bold cyan] [bold white]Choix:[/bold white] ", end="")
        try:
            raw = input().strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[bold red]Bye.[/bold red]")
            sys.exit(0)

        if raw == "0":
            console.print("[bold red]Bye.[/bold red]")
            sys.exit(0)

        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return int(raw) - 1

        console.print(f"[red]  ✘ Entrez un nombre entre 1 et {len(options)} (ou 0 pour quitter)[/red]")


def interactive_menu():
    """Menu principal interactif — aucun argument CLI requis"""

    while True:
        display_banner()

        # ── MENU PRINCIPAL
        choice = prompt_menu("◆ FURY DIAGNOSTIC TOOL — MENU PRINCIPAL", [
            ("SNI TESTER",         "DNS + Ports + TLS Handshake + Cert + Fronting"),
            ("HTTP METHOD CHECKER", "Tous les ports × toutes les méthodes HTTP du monde"),
            ("HTTP FAST",          "Ports ouverts × méthodes STANDARD seulement"),
            ("FULL DIAGNOSTIC",    "SNI TESTER + HTTP METHOD CHECKER complets"),
            ("SECURITY AUDIT",     "Détection failles — Headers, TLS, Méthodes, Redirect"),
            ("À PROPOS",           "Créateur · Outil · Communauté TERMUX HACKERS AFRICA"),
        ])

        # ── À PROPOS (pas besoin de host)
        if choice == 5:
            show_about()
            continue

        # ── SAISIE HOST
        console.print()
        console.print(Rule("[bold cyan]CONFIGURATION[/bold cyan]", style="cyan"))
        host = ""
        while not host:
            host = prompt_input("Host / domaine cible", "888starz.bet ou google.com")
            if not host:
                console.print("[red]  ✘ Le host ne peut pas être vide.[/red]")

        # ── OPTIONS SELON MODE
        if choice == 0:  # SNI TESTER
            extra_raw = prompt_input(
                "SNI supplémentaires (optionnel, séparer par virgule)",
                "www.888starz.bet,api.888starz.bet  [Entrée pour ignorer]"
            )
            fronting_raw = prompt_input(
                "Hosts fronting à tester (optionnel)",
                "cloudflare.com,ajax.googleapis.com  [Entrée pour ignorer]"
            )
            extra_sni  = [x.strip() for x in extra_raw.split(",") if x.strip()]
            fronting   = [x.strip() for x in fronting_raw.split(",") if x.strip()]

            console.print()
            run_full_diagnostic(host, extra_sni, fronting)

        elif choice == 1:  # HTTP FULL
            console.print()
            run_http_method_checker(host, fast_mode=False)

        elif choice == 2:  # HTTP FAST
            console.print()
            run_http_method_checker(host, fast_mode=True)

        elif choice == 4:  # SECURITY AUDIT
            console.print()
            run_security_audit(host)

        elif choice == 3:  # FULL
            extra_raw = prompt_input(
                "SNI supplémentaires (optionnel)",
                "www.888starz.bet  [Entrée pour ignorer]"
            )
            fronting_raw = prompt_input(
                "Hosts fronting (optionnel)",
                "cloudflare.com  [Entrée pour ignorer]"
            )
            extra_sni = [x.strip() for x in extra_raw.split(",") if x.strip()]
            fronting  = [x.strip() for x in fronting_raw.split(",") if x.strip()]

            console.print()
            run_full_diagnostic(host, extra_sni, fronting)
            console.print(Rule("[bold magenta]HTTP METHOD CHECKER[/bold magenta]", style="magenta"))
            run_http_method_checker(host, fast_mode=False)

        # ── CONTINUER OU QUITTER
        console.print()
        console.print(Rule(style="magenta"))
        console.print(f"[bold cyan]  ▶[/bold cyan] [bold white]Nouveau scan ? (o/n):[/bold white] ", end="")
        try:
            again = input().strip().lower()
        except (EOFError, KeyboardInterrupt):
            again = "n"

        if again not in ("o", "oui", "y", "yes"):
            console.print("\n[bold magenta]◆ FURY TOOL — SESSION TERMINÉE ◆[/bold magenta]")
            sys.exit(0)

        console.clear()


# ═══════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════

if __name__ == "__main__":
    interactive_menu()
