#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Exposure Mapper
---------------
Script per automatizzare (in modo OSINT + nmap) la raccolta e correlazione di:
- domini / sottodomini
- indirizzi IP
- servizi esposti

Dipendenze:
    pip install requests

Richiede nmap installato sul sistema se abiliti la scansione attiva.

USO ESEMPIO:
    python exposure_mapper.py \
        --domain example.com \
        --domain example.org \
        --shodan-key SHODAN_API_KEY \
        --run-nmap \
        --out-prefix report_example

ATTENZIONE: eseguire scansioni solo su asset per cui si ha autorizzazione.
"""

import argparse
import csv
import ipaddress
import json
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

import requests


# ==========================
# DATA CLASSES
# ==========================

@dataclass
class DomainAsset:
    root_domain: str
    fqdn: str       # fully qualified domain name (sub.example.com)
    ip_addresses: List[str]  # IPv4/IPv6 come stringhe


@dataclass
class ServiceAsset:
    ip: str
    port: int
    protocol: str
    service_name: str
    product: str
    version: str
    source: str  # "nmap", "shodan", ecc.


# ==========================
# UTILITY
# ==========================

def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def run_cmd(cmd: List[str], timeout: int = 300) -> Tuple[int, str, str]:
    """Esegue un comando di sistema e restituisce (returncode, stdout, stderr)."""
    process = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        stdout, stderr = process.communicate()
        return 1, stdout, f"TimeoutExpired: {stderr}"
    return process.returncode, stdout, stderr


# ==========================
# 1. PASSIVE RECON: CRT.SH
# ==========================

def fetch_subdomains_from_crtsh(domain: str, delay: float = 1.0) -> Set[str]:
    """
    Estrae sottodomini da crt.sh usando l'output JSON.
    """
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    print(f"[crt.sh] Fetching subdomains for {domain} ...")
    try:
        resp = requests.get(url, timeout=30)
        time.sleep(delay)  # per non essere troppo aggressivi
        if resp.status_code != 200:
            print(f"[crt.sh] HTTP {resp.status_code} per {domain}")
            return set()

        data = resp.json()
        subdomains: Set[str] = set()
        for entry in data:
            name_value = entry.get("name_value", "")
            # Ci possono essere più domini separati da newline
            for line in name_value.splitlines():
                fqdn = line.strip().lower()
                if fqdn.endswith(domain.lower()):
                    subdomains.add(fqdn)
        print(f"[crt.sh] Trovati {len(subdomains)} FQDN per {domain}")
        return subdomains
    except Exception as e:
        print(f"[crt.sh] Errore per {domain}: {e}")
        return set()


# ==========================
# 2. DNS RESOLUTION
# ==========================

def resolve_fqdn_to_ips(fqdn: str) -> List[str]:
    """
    Risolve un FQDN in una lista di indirizzi IP (A/AAAA).
    """
    try:
        _, _, ip_list = socket.gethostbyname_ex(fqdn)
        return list(set(ip_list))
    except socket.gaierror:
        return []
    except Exception as e:
        print(f"[DNS] Errore risolvendo {fqdn}: {e}")
        return []


def build_domain_assets(root_domains: List[str]) -> Tuple[List[DomainAsset], Set[str]]:
    """
    Per ogni root domain:
      - prende i subdomains da crt.sh
      - aggiunge anche il dominio root
      - risolve ogni FQDN in IP
    Ritorna:
      - lista di DomainAsset
      - set di IP unici da usare per la fase successiva
    """
    domain_assets: List[DomainAsset] = []
    all_ips: Set[str] = set()

    for root in root_domains:
        subdomains = fetch_subdomains_from_crtsh(root)
        # Includi anche il dominio root
        subdomains.add(root.lower())

        for fqdn in sorted(subdomains):
            ips = resolve_fqdn_to_ips(fqdn)
            if not ips:
                continue
            asset = DomainAsset(root_domain=root, fqdn=fqdn, ip_addresses=ips)
            domain_assets.append(asset)
            all_ips.update(ips)

    return domain_assets, all_ips


# ==========================
# 3. SHODAN (OPZIONALE)
# ==========================

def query_shodan_for_ip(ip: str, api_key: str) -> List[ServiceAsset]:
    """
    Interroga Shodan per un singolo IP.
    Devi fornire una Shodan API key valida.
    """
    url = f"https://api.shodan.io/shodan/host/{ip}?key={api_key}"
    try:
        resp = requests.get(url, timeout=30)
        if resp.status_code == 404:
            # Nessun dato
            return []
        if resp.status_code != 200:
            print(f"[Shodan] HTTP {resp.status_code} per {ip}")
            return []

        data = resp.json()
        services: List[ServiceAsset] = []
        for item in data.get("data", []):
            port = item.get("port")
            transport = item.get("transport", "tcp")
            product = item.get("product") or ""
            version = item.get("version") or ""
            service = item.get("_shodan", {}).get("module", "") or item.get("hostnames", [""])[0]

            if port is None:
                continue

            services.append(
                ServiceAsset(
                    ip=ip,
                    port=int(port),
                    protocol=transport,
                    service_name=str(service),
                    product=product,
                    version=version,
                    source="shodan",
                )
            )
        return services
    except Exception as e:
        print(f"[Shodan] Errore per {ip}: {e}")
        return []


def collect_shodan_services(ips: Set[str], api_key: str) -> List[ServiceAsset]:
    all_services: List[ServiceAsset] = []
    for ip in sorted(ips):
        if not is_ip(ip):
            continue
        print(f"[Shodan] Querying {ip}")
        services = query_shodan_for_ip(ip, api_key)
        all_services.extend(services)
        time.sleep(1.1)  # per non sforare rate limit free
    return all_services


# ==========================
# 4. NMAP (OPZIONALE)
# ==========================

def nmap_scan_ip(ip: str, ports: str = "1-1000") -> List[ServiceAsset]:
    """
    Esegue nmap -sV su un singolo IP e ritorna l'elenco dei servizi.
    Richiede nmap installato sul sistema.
    """
    cmd = [
        "nmap",
        "-sV",
        "-Pn",       # non fare ping discovery (può essere bloccato)
        "-T4",
        "-p", ports,
        "-oX", "-",  # output XML su stdout
        ip,
    ]
    print(f"[nmap] Scansione {ip} (ports {ports})")
    rc, stdout, stderr = run_cmd(cmd, timeout=600)
    if rc != 0:
        print(f"[nmap] Errore su {ip}: {stderr}")
        return []

    # Parsing minimale dell'XML per non introdurre dipendenze extra.
    # (Per qualcosa di più robusto potresti usare python-libnmap o lxml)
    import xml.etree.ElementTree as ET  # import locale

    services: List[ServiceAsset] = []
    try:
        root = ET.fromstring(stdout)
        for host in root.findall("host"):
            for port_elem in host.findall("ports/port"):
                port_id = port_elem.get("portid")
                proto = port_elem.get("protocol", "tcp")

                state_elem = port_elem.find("state")
                if state_elem is None or state_elem.get("state") != "open":
                    continue

                service_elem = port_elem.find("service") or {}
                name = service_elem.get("name", "") if hasattr(service_elem, "get") else ""
                product = service_elem.get("product", "") if hasattr(service_elem, "get") else ""
                version = service_elem.get("version", "") if hasattr(service_elem, "get") else ""

                services.append(
                    ServiceAsset(
                        ip=ip,
                        port=int(port_id),
                        protocol=proto,
                        service_name=name,
                        product=product,
                        version=version,
                        source="nmap",
                    )
                )
    except Exception as e:
        print(f"[nmap] Errore parsing XML per {ip}: {e}")

    return services


def collect_nmap_services(ips: Set[str], ports: str = "1-1000") -> List[ServiceAsset]:
    all_services: List[ServiceAsset] = []
    for ip in sorted(ips):
        if not is_ip(ip):
            continue
        services = nmap_scan_ip(ip, ports=ports)
        all_services.extend(services)
    return all_services


# ==========================
# 5. CORRELAZIONE & REPORT
# ==========================

def correlate_domains_to_services(
    domain_assets: List[DomainAsset],
    services: List[ServiceAsset],
) -> Dict[str, Dict]:
    """
    Crea una mappa:
        fqdn -> {
            "root_domain": str,
            "ips": [...],
            "services": [ServiceAsset, ...]
        }

    (Utilizzabile per ulteriori analisi/reportistica più avanzata.)
    """
    fqdn_to_ips: Dict[str, List[str]] = {}
    for d in domain_assets:
        fqdn_to_ips.setdefault(d.fqdn, [])
        for ip in d.ip_addresses:
            if ip not in fqdn_to_ips[d.fqdn]:
                fqdn_to_ips[d.fqdn].append(ip)

    ip_to_services: Dict[str, List[ServiceAsset]] = {}
    for s in services:
        ip_to_services.setdefault(s.ip, []).append(s)

    correlation: Dict[str, Dict] = {}
    for d in domain_assets:
        fqdn_services: List[ServiceAsset] = []
        for ip in d.ip_addresses:
            fqdn_services.extend(ip_to_services.get(ip, []))

        correlation[d.fqdn] = {
            "root_domain": d.root_domain,
            "ips": d.ip_addresses,
            "services": fqdn_services,
        }

    return correlation


def write_assets_csv(path: Path, domain_assets: List[DomainAsset]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["root_domain", "fqdn", "ip_addresses"])
        for a in domain_assets:
            writer.writerow([a.root_domain, a.fqdn, ",".join(a.ip_addresses)])
    print(f"[report] Salvato {path}")


def write_services_csv(path: Path, services: List[ServiceAsset]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["ip", "port", "protocol", "service_name", "product", "version", "source"])
        for s in services:
            writer.writerow([
                s.ip,
                s.port,
                s.protocol,
                s.service_name,
                s.product,
                s.version,
                s.source,
            ])
    print(f"[report] Salvato {path}")


def write_correlation_json(path: Path, correlation: Dict[str, Dict]) -> None:
    serializable = {}
    for fqdn, data in correlation.items():
        serializable[fqdn] = {
            "root_domain": data["root_domain"],
            "ips": data["ips"],
            "services": [asdict(s) for s in data["services"]],
        }
    with path.open("w", encoding="utf-8") as f:
        json.dump(serializable, f, indent=2, ensure_ascii=False)
    print(f"[report] Salvato {path}")


# ==========================
# 6. MAIN
# ==========================

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Raccolta automatizzata di domini, IP e servizi esposti."
    )
    p.add_argument(
        "--domain",
        "-d",
        action="append",
        help="Dominio radice (può essere specificato più volte).",
        required=True,
    )
    p.add_argument(
        "--shodan-key",
        help="Shodan API key (opzionale, abilita raccolta dati da Shodan).",
    )
    p.add_argument(
        "--run-nmap",
        action="store_true",
        help="Se settato, esegue nmap sugli IP raccolti.",
    )
    p.add_argument(
        "--nmap-ports",
        default="1-1000",
        help="Intervallo porte da scansionare con nmap (default: 1-1000).",
    )
    p.add_argument(
        "--out-prefix",
        default="exposure",
        help="Prefisso base per i file di output (default: exposure).",
    )
    return p.parse_args()


def main() -> None:
    args = parse_args()
    root_domains = args.domain
    out_prefix = args.out_prefix

    print("[*] Inizio raccolta domain/IP via crt.sh + DNS ...")
    domain_assets, ip_set = build_domain_assets(root_domains)
    print(f"[*] Trovati {len(domain_assets)} asset di dominio, {len(ip_set)} IP unici")

    all_services: List[ServiceAsset] = []

    # Shodan (opzionale)
    if args.shodan_key:
        print("[*] Raccolta servizi da Shodan ...")
        shodan_services = collect_shodan_services(ip_set, args.shodan_key)
        print(f"[*] Trovati {len(shodan_services)} servizi tramite Shodan")
        all_services.extend(shodan_services)

    # nmap (opzionale)
    if args.run_nmap:
        print("[*] Scansione attiva con nmap (richiede autorizzazione!) ...")
        nmap_services = collect_nmap_services(ip_set, ports=args.nmap_ports)
        print(f"[*] Trovati {len(nmap_services)} servizi tramite nmap")
        all_services.extend(nmap_services)

    # Dedup servizi (ip,port,proto,source)
    unique_services: Dict[Tuple[str, int, str, str], ServiceAsset] = {}
    for s in all_services:
        key = (s.ip, s.port, s.protocol, s.source)
        if key not in unique_services:
            unique_services[key] = s
    all_services = list(unique_services.values())

    # Correlazione fqdn -> IP -> servizi
    correlation = correlate_domains_to_services(domain_assets, all_services)

    # Report
    out_assets = Path(f"{out_prefix}_assets.csv")
    out_services = Path(f"{out_prefix}_services.csv")
    out_corr = Path(f"{out_prefix}_correlation.json")

    write_assets_csv(out_assets, domain_assets)
    write_services_csv(out_services, all_services)
    write_correlation_json(out_corr, correlation)

    print("[*] Completato.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrotto dall'utente.")
        sys.exit(1)
