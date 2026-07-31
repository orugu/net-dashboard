#!/usr/bin/env python3
"""`net map`: 네트워크 구조를 명령어 한 번으로 터미널에서 바로 확인하는 도구.

net_dashboard.py의 스캔 엔진(병렬 nmap + MAC 벤더 매칭)을 그대로 재사용하고,
여기에 게이트웨이/DNS/내 IP 같은 "지금 이 네트워크가 뭔지"에 대한 정보와,
발견한 포트에 대한 짧은 배너 그래빙(SSH 버전, HTTP Server 헤더)을 더해서
브라우저 없이 터미널 출력만으로 네트워크 구조를 파악할 수 있게 한다.

사용법:
    python3 net_map.py [CIDR]   (생략하면 자동 탐지된 첫 대역)
    (보통은 `net map` 명령으로 실행 — ~/.zshrc 참고)
"""
import subprocess
import re
import socket
import sys
import os
import ipaddress
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import net_dashboard as nd  # noqa: E402

# 배너를 떠볼 가치가 있는 흔한 포트만 (전부 다 하면 느려짐)
BANNER_PORTS = {"21", "22", "23", "25", "80", "3389", "8000", "8080", "8443", "8888", "5000"}


def get_gateway_info():
    out = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True).stdout
    gw = iface = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("gateway:"):
            gw = line.split(":", 1)[1].strip()
        elif line.startswith("interface:"):
            iface = line.split(":", 1)[1].strip()
    return gw, iface


def get_dns_servers():
    out = subprocess.run(["scutil", "--dns"], capture_output=True, text=True).stdout
    servers = []
    for m in re.finditer(r"nameserver\[\d+\] : (\S+)", out):
        if m.group(1) not in servers:
            servers.append(m.group(1))
    return servers


def grab_banner(ip, port_str, service, timeout=1.2):
    if port_str not in BANNER_PORTS:
        return None
    port = int(port_str)
    try:
        if port == 22:
            with socket.create_connection((ip, port), timeout=timeout) as s:
                return s.recv(128).decode(errors="replace").strip()
        # 나머지는 HTTP로 가정하고 HEAD 찔러서 Server 헤더 확인
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
            data = s.recv(2048).decode(errors="replace")
        m = re.search(r"(?im)^Server:\s*(.+)$", data)
        if m:
            return m.group(1).strip()
        m = re.search(r"(?im)^HTTP/\d\.\d\s+(\d+)", data)
        return f"HTTP {m.group(1)}" if m else None
    except Exception:
        return None


def main():
    cidr_arg = sys.argv[1] if len(sys.argv) > 1 else None
    if cidr_arg:
        if cidr_arg.startswith("-"):
            print(f"알 수 없는 옵션입니다: {cidr_arg!r} (net map은 CIDR 인자 하나만 받습니다, 예: net map 192.168.1.0/24)")
            return
        try:
            ipaddress.ip_network(cidr_arg, strict=False)
        except ValueError:
            print(f"잘못된 CIDR입니다: {cidr_arg!r} (예: 192.168.1.0/24 형식)")
            return
    ranges = nd.detect_ranges()
    if not ranges:
        print("탐지된 네트워크 대역이 없습니다. Wi-Fi/이더넷 연결을 확인하세요.")
        return
    target = cidr_arg or ranges[0]

    gw, iface = get_gateway_info()
    iface = iface or "en0"
    my_ip = subprocess.run(["ipconfig", "getifaddr", iface], capture_output=True, text=True).stdout.strip()
    dns = get_dns_servers()

    print(f"인터페이스: {iface}    내 IP: {my_ip or '?'}    대역: {target}")
    print(f"게이트웨이: {gw or '?'}    DNS: {', '.join(dns) if dns else '?'}")
    if len(ranges) > 1:
        others = ", ".join(r for r in ranges if r != target)
        print(f"기타 탐지된 대역: {others}")
    print(f"\n스캔 중... ({nd.PARALLEL_WORKERS}-way 병렬, top {nd.TOP_PORTS} 포트)\n")

    hosts = nd.run_scan(target)

    print(f"총 {len(hosts)}대 발견\n")

    vendor_counts = {}
    for h in hosts:
        v = h["vendor"] or "알수없음"
        vendor_counts[v] = vendor_counts.get(v, 0) + 1
    print("제조사 구성:")
    for v, c in sorted(vendor_counts.items(), key=lambda x: -x[1]):
        print(f"  {v}: {c}대")
    print()

    # 배너는 (ip, port) 쌍이 많을 수 있어서 병렬로 그래빙
    banner_targets = [
        (h["ip"], p["port"], p["service"])
        for h in hosts
        for p in h["ports"]
        if p["port"] in BANNER_PORTS
    ]
    banners = {}
    if banner_targets:
        with ThreadPoolExecutor(max_workers=20) as ex:
            results = ex.map(lambda t: grab_banner(t[0], t[1], t[2]), banner_targets)
            for (ip, port, _), banner in zip(banner_targets, results):
                if banner:
                    banners[(ip, port)] = banner

    print(f"{'IP':<16} {'Hostname':<26} {'MAC':<18} {'Vendor':<18} Ports")
    print("-" * 100)
    for h in hosts:
        ports_str = ", ".join(f"{p['port']}/{p['proto']}({p['service']})" for p in h["ports"]) or "-"
        print(
            f"{h['ip']:<16} {(h['hostname'] or '-')[:26]:<26} "
            f"{(h['mac'] or '-'):<18} {(h['vendor'] or '-')[:18]:<18} {ports_str}"
        )
        for p in h["ports"]:
            banner = banners.get((h["ip"], p["port"]))
            if banner:
                print(f"    └─ {p['port']}: {banner[:90]}")


if __name__ == "__main__":
    main()
