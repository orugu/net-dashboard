#!/usr/bin/env python3
"""현재 연결된 네트워크(들)의 모든 기기와 열린 포트를 스캔해서
localhost:65523 에 HTML 대시보드로 띄우는 도구.

사용법:
    python3 net_dashboard.py [포트]     (기본 포트 65523, 인자로 커스텀 포트 지정 가능)
    브라우저에서 http://localhost:<포트> 접속

이 맥에 붙어있는 모든 인터페이스(Wi-Fi/이더넷/VPN utun 등)의 서브넷을 자동 탐지해서
각각을 독립된 "대역"으로 취급하고, 화면 상단 탭으로 전환하며 볼 수 있게 한다.
로컬 인터페이스에 주소가 없고 라우팅으로만 붙는 내부망(예: VPN이 라우트만 밀어주는 대역)은
자동 탐지가 안 되므로, 필요하면 EXTRA_RANGES에 CIDR을 직접 추가하면 탭에 같이 뜬다.

내부적으로 nmap(-Pn --top-ports)으로 host discovery + 포트 스캔을 하고,
각 호스트의 MAC은 로컬 ARP 테이블에서 읽어와 nmap의 OUI DB로 제조사를 매칭한다.
대역별로 독립된 백그라운드 스레드에서 스캔하고, 페이지는 5초마다 자동 새로고침된다.
"""
import subprocess
import re
import socket
import html
import threading
import time
import glob
import os
import tempfile
import ipaddress
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote, unquote

_PROGRESS_RE = re.compile(r"About ([\d.]+)% done")


def _resolve_port():
    # sys.argv는 프로세스 전역이라, net_map.py처럼 이 모듈을 import만 하는 스크립트가
    # 자기 자신의 인자(예: "net map --foo"의 "--foo")를 들고 있어도 여기서 그대로 보인다.
    # "-"로 시작하는 값은 이 모듈 자신에게 온 포트 인자가 아니라 남의 옵션 플래그일
    # 가능성이 높으니 조용히 무시한다(실측: import 시점에 엉뚱한 경고가 찍히는 걸 발견).
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        try:
            return int(sys.argv[1])
        except ValueError:
            print(f"잘못된 포트: {sys.argv[1]!r}, 기본값(65523) 사용", file=sys.stderr)
    env = os.environ.get("NET_DASHBOARD_PORT")
    if env:
        try:
            return int(env)
        except ValueError:
            pass
    return 65523


PORT = _resolve_port()
TOP_PORTS = 100

# 로컬 인터페이스로 자동 탐지 안 되는 내부망(라우트로만 붙는 VPN 대역 등)을 쓰고 싶으면
# 여기에 CIDR 문자열을 직접 추가하면 탭에 같이 나타난다. 예: ["10.10.0.0/24"]
EXTRA_RANGES = []

OUI_DB_GLOBS = [
    "/opt/homebrew/Cellar/nmap/*/share/nmap/nmap-mac-prefixes",
    "/usr/share/nmap/nmap-mac-prefixes",
    "/usr/local/share/nmap/nmap-mac-prefixes",
]

_oui_cache = {}


def _load_oui_db():
    path = None
    for pattern in OUI_DB_GLOBS:
        matches = glob.glob(pattern)
        if matches:
            path = matches[0]
            break
    if not path:
        return
    with open(path, "r", errors="ignore") as f:
        for line in f:
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                _oui_cache[parts[0].upper()] = parts[1]


_load_oui_db()


def mac_vendor(mac):
    if not mac:
        return None
    oui = mac.replace(":", "").replace("-", "").upper()[:6]
    return _oui_cache.get(oui, "알수없음")


def detect_ranges():
    """ifconfig로 이 맥에 붙은 모든 인터페이스의 서브넷을 뽑아 CIDR 리스트로 반환.
    루프백/링크로컬/점대점(/32) VPN 주소는 스캔할 대역이 없으므로 제외한다."""
    out = subprocess.run(["ifconfig"], capture_output=True, text=True).stdout
    ranges = []
    seen = set()
    for m in re.finditer(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]+)", out):
        ip, mask_hex = m.groups()
        if ip.startswith("127.") or ip.startswith("169.254."):
            continue
        mask_int = int(mask_hex, 16)
        prefix = bin(mask_int).count("1")
        if prefix >= 31:  # 점대점/단일호스트 VPN 주소는 스캔할 대역이 없음
            continue
        try:
            net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
        except ValueError:
            continue
        cidr = str(net)
        if cidr not in seen:
            seen.add(cidr)
            ranges.append(cidr)
    for extra in EXTRA_RANGES:
        if extra not in seen:
            seen.add(extra)
            ranges.append(extra)
    return ranges


def _detect_ranges_with_retry(retries=6, delay=2):
    """네트워크 전환 중(Wi-Fi 바뀌는 순간 등) 잠깐 아무 인터페이스에도 IP가 없을 수 있어서
    몇 번 재시도한다. 하드코딩된 기본 대역으로 얼버무리지 않는다 — 잘못된 대역을 스캔하는
    것보다는, 정말 못 찾았을 때 빈 목록으로 솔직하게 두는 게 낫다(2026-07-30: 이전엔
    실패 시 무조건 "192.168.1.0/24"로 폴백했는데, 실제로 다른 대역(192.168.0.x)에
    붙어있을 때도 그 값이 반환돼서 엉뚱한 대역을 스캔한 사례를 발견해서 수정)."""
    for i in range(retries):
        ranges = detect_ranges()
        if ranges:
            return ranges
        if i < retries - 1:
            time.sleep(delay)
    return []


def range_label(cidr):
    """192.168.1.0/24 -> '192.168.1.x' 같은 사람이 읽기 쉬운 탭 라벨로 변환."""
    ip, bits = cidr.split("/")
    bits = int(bits)
    keep = max(0, bits // 8)
    octets = ip.split(".")
    for i in range(keep, 4):
        octets[i] = "x"
    return ".".join(octets)


def get_mac_for_ip(ip):
    try:
        out = subprocess.run(
            ["arp", "-n", ip], capture_output=True, text=True, timeout=3
        ).stdout
        if "incomplete" in out:
            return None
        m = re.search(r"at ([0-9a-fA-F:]{11,17})", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


PARALLEL_WORKERS = (os.cpu_count() or 4) * 4  # CPU 코어 수 * 4개로 nmap 프로세스를 동시에 띄운다


def _chunk_ips(cidr, n):
    """cidr의 호스트 IP들을 n개 워커에 인터리브(1,5,9... / 2,6,10... 식)로 분배.
    앞/뒤로 자르지 않고 골고루 섞는 이유: 대역 앞부분에 응답 없는 IP가 몰려 있으면
    특정 워커만 노는 상황을 피하기 위함."""
    net = ipaddress.ip_network(cidr, strict=False)
    ips = [str(ip) for ip in net.hosts()] or [str(net.network_address)]
    n = max(1, min(n, len(ips)))
    chunks = [ips[i::n] for i in range(n)]
    return [c for c in chunks if c]


def _parse_gnmap(gnmap_output):
    hosts = []
    for line in gnmap_output.splitlines():
        # -oG는 호스트당 "Status: Up" 줄과 "Ports: ..." 줄을 따로 찍는다.
        # Ports 줄만 취급해야 호스트가 중복으로 잡히지 않는다.
        if not line.startswith("Host:") or "Ports:" not in line:
            continue
        m_ip = re.match(r"Host:\s+(\S+)", line)
        if not m_ip:
            continue
        ip = m_ip.group(1)
        ports = []
        m_ports = re.search(r"Ports:\s+(.*?)(?:\tIgnored|\s*$)", line)
        if m_ports:
            for entry in m_ports.group(1).split(","):
                fields = entry.strip().split("/")
                if len(fields) >= 5 and fields[1] == "open":
                    ports.append(
                        {"port": fields[0], "proto": fields[2], "service": fields[4] or "?"}
                    )
        mac = get_mac_for_ip(ip)
        vendor = mac_vendor(mac) if mac else None
        hostname = None
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass
        hosts.append(
            {"ip": ip, "mac": mac, "vendor": vendor, "hostname": hostname, "ports": ports}
        )
    hosts.sort(key=lambda h: tuple(int(x) for x in h["ip"].split(".")))
    return hosts


def _run_nmap_chunk(ip_list, progress_cb, hang_timeout=300):
    """ip_list(문자열 IP들)만 대상으로 nmap 한 번 돌리고 gnmap 텍스트를 반환.
    -iL로 IP 목록 파일을 넘긴다(전체 대역이 아니라 이 워커가 맡은 IP들만).

    `for line in proc.stdout`는 프로세스가 stdout을 닫아야(=종료해야) 끝나기 때문에
    자체적으로는 타임아웃이 없다 — nmap이 어떤 이유로든 멈춰버리면 이 스레드가
    영원히 블록되고, run_scan()의 join()도 영원히 안 끝나서 스캔 전체(net map/대시보드)가
    통째로 멈춰버리는 잠재적 데드락이 있었다(코드 리뷰로 발견, 2026-07-30). 워치독
    스레드로 hang_timeout(기본 300초) 넘게 살아있으면 강제 종료해서 최소한 다른
    청크는 정상 진행되게 방어한다."""
    fd, iplist_path = tempfile.mkstemp(suffix=".txt")
    gnmap_fd, gnmap_path = tempfile.mkstemp(suffix=".gnmap")
    os.close(gnmap_fd)
    watchdog = None
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(ip_list))
        cmd = [
            "nmap", "-Pn", "-T4", "-v", "--stats-every", "2s",
            f"--top-ports={TOP_PORTS}", "--open", "-iL", iplist_path, "-oG", gnmap_path,
        ]
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1
        )
        watchdog = threading.Timer(hang_timeout, proc.kill)
        watchdog.daemon = True
        watchdog.start()

        got_stats = False
        for line in proc.stdout:
            m = _PROGRESS_RE.search(line)
            if m:
                got_stats = True
                progress_cb(float(m.group(1)))
        proc.wait(timeout=30)
        if not got_stats:
            # 워커당 IP 수가 적으면 stats 라인이 찍히기 전에 끝나버리는 경우가 많음 -> 완료로 간주
            progress_cb(100.0)
        with open(gnmap_path, "r", errors="ignore") as f:
            return f.read()
    except Exception:
        # 워치독이 죽였거나 그 외 어떤 이유로든 실패해도, 그때까지 gnmap에 쓰인
        # 부분 결과라도 살려서 반환한다(이 청크만 불완전해도 나머지 청크는 정상 반영).
        try:
            with open(gnmap_path, "r", errors="ignore") as f:
                return f.read()
        except OSError:
            return ""
    finally:
        if watchdog:
            watchdog.cancel()
        for p in (iplist_path, gnmap_path):
            try:
                os.remove(p)
            except OSError:
                pass


def _ping_sweep_alive_ips(cidr, timeout=300):
    """--open 옵션의 실제 맹점을 보완하는 보조 스윕.
    실측(2026-07-30): `nmap -Pn --open`은 열린 포트가 하나도 없는 호스트를 gnmap
    출력에서 아예 통째로 빼버린다(Host: 줄 자체가 안 찍힘) — 그래서 방화벽으로
    전 포트를 막아둔 살아있는 기기(흔히 스마트폰/일부 IoT)는 포트스캔만으로는
    "존재 자체가 안 보이는" 상태가 된다. "네트워크에 있는 걸 다 보여준다"는
    목적에 어긋나므로, ICMP/ARP 기반 ping sweep으로 별도 확인해서 합친다."""
    try:
        proc = subprocess.run(
            ["nmap", "-sn", "-oG", "-", cidr],
            capture_output=True, text=True, timeout=timeout,
        )
    except Exception:
        return []
    ips = []
    for line in proc.stdout.splitlines():
        if line.startswith("Host:") and "Status: Up" in line:
            m = re.match(r"Host:\s+(\S+)", line)
            if m:
                ips.append(m.group(1))
    return ips


def run_scan(cidr, on_progress=None, workers=PARALLEL_WORKERS):
    """대역을 workers개로 쪼개 nmap을 병렬로 돌린다. 논-루트 TCP connect 스캔은
    프로세스 하나당 동시 커넥션 수에 자체 상한이 있어서, 프로세스를 여러 개 띄우면
    그 상한을 우회해서 실제 벽시계 시간이 눈에 띄게 줄어든다."""
    chunks = _chunk_ips(cidr, workers)
    n = len(chunks)
    progresses = [0.0] * n
    prog_lock = threading.Lock()

    def progress_cb(idx, pct):
        with prog_lock:
            progresses[idx] = pct
            if on_progress:
                on_progress(sum(progresses) / n)

    outputs = [None] * n
    ping_sweep_result = []

    def worker(i, chunk):
        outputs[i] = _run_nmap_chunk(chunk, lambda pct: progress_cb(i, pct))

    def ping_sweep_worker():
        ping_sweep_result.extend(_ping_sweep_alive_ips(cidr))

    # 포트스캔(청크별 워커들)과 ping sweep은 서로 독립적인 별개의 nmap 실행이라
    # 순차로 돌리면 시간이 그냥 더해진다 — 병렬로 같이 돌려서 전체 소요시간을
    # max(포트스캔, ping sweep) 수준으로 줄인다(2026-07-30 실측: 순차 실행 시 28초
    # 걸리던 스캔이 ping sweep 추가 후 53초로 늘어난 것을 발견하고 병렬화로 수정).
    threads = [threading.Thread(target=worker, args=(i, c)) for i, c in enumerate(chunks)]
    threads.append(threading.Thread(target=ping_sweep_worker))
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    combined = "\n".join(o for o in outputs if o)
    hosts = _parse_gnmap(combined)

    known_ips = {h["ip"] for h in hosts}
    for ip in ping_sweep_result:
        if ip in known_ips:
            continue
        mac = get_mac_for_ip(ip)
        vendor = mac_vendor(mac) if mac else None
        hostname = None
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass
        hosts.append({"ip": ip, "mac": mac, "vendor": vendor, "hostname": hostname, "ports": []})
        known_ips.add(ip)

    hosts.sort(key=lambda h: tuple(int(x) for x in h["ip"].split(".")))
    return hosts


KNOWN_RANGES = _detect_ranges_with_retry()
_lock = threading.Lock()
_ranges_state = {
    cidr: {
        "data": None, "scanning": False, "ts": None, "error": None, "progress": 0.0,
    }
    for cidr in KNOWN_RANGES
}


def do_scan_async(cidr):
    with _lock:
        state = _ranges_state.setdefault(
            cidr, {"data": None, "scanning": False, "ts": None, "error": None, "progress": 0.0}
        )
        if cidr not in KNOWN_RANGES:
            KNOWN_RANGES.append(cidr)
        if state["scanning"]:
            return
        state["scanning"] = True
        state["error"] = None
        state["progress"] = 0.0

    def on_progress(pct):
        with _lock:
            _ranges_state[cidr]["progress"] = pct

    def worker():
        try:
            data = run_scan(cidr, on_progress=on_progress)
            with _lock:
                _ranges_state[cidr]["data"] = data
                _ranges_state[cidr]["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
                _ranges_state[cidr]["progress"] = 100.0
        except Exception as e:
            with _lock:
                _ranges_state[cidr]["error"] = str(e)
        finally:
            with _lock:
                _ranges_state[cidr]["scanning"] = False

    threading.Thread(target=worker, daemon=True).start()


def render_html(selected_cidr):
    if selected_cidr is None:
        return """<!doctype html>
<html lang="ko"><head><meta charset="utf-8">
<title>네트워크 기기/포트 대시보드</title>
<meta http-equiv="refresh" content="5">
<style>
  body { font-family: -apple-system, sans-serif; background:#0b0f14; color:#e6edf3; margin:0; padding:24px; }
  h1 { font-size:20px; }
  p { color:#8b949e; }
</style>
</head>
<body>
<h1>네트워크 기기 / 포트 대시보드</h1>
<p>탐지된 네트워크 대역이 없습니다. Wi-Fi/이더넷 연결을 확인하세요 (자동으로 재시도 중, 5초마다 새로고침).</p>
</body></html>"""

    with _lock:
        ranges = list(KNOWN_RANGES)
        state = dict(_ranges_state.get(selected_cidr, {}))

    data = state.get("data")
    scanning = state.get("scanning", False)
    ts = state.get("ts")
    error = state.get("error")
    progress = state.get("progress", 0.0)

    tabs_html = ""
    for cidr in ranges:
        active = " active" if cidr == selected_cidr else ""
        tabs_html += (
            f'<a class="tab{active}" href="/?range={quote(cidr, safe="")}">'
            f'{html.escape(range_label(cidr))}</a>'
        )

    rows = ""
    if data is not None:
        for h in data:
            if h["ports"]:
                ports_html = "".join(
                    f'<span class="port">{p["port"]}/{p["proto"]} '
                    f'<small>{html.escape(p["service"])}</small></span>'
                    for p in h["ports"]
                )
            else:
                ports_html = '<span class="none">-</span>'
            rows += f"""
            <tr>
              <td class="ip">{html.escape(h["ip"])}</td>
              <td>{html.escape(h["hostname"] or "-")}</td>
              <td>{html.escape(h["mac"] or "-")}</td>
              <td>{html.escape(h["vendor"] or "-")}</td>
              <td>{ports_html}</td>
            </tr>"""
        if not rows:
            rows = '<tr><td colspan="5" class="empty">발견된 기기 없음</td></tr>'
    else:
        rows = '<tr><td colspan="5" class="empty">아직 스캔 결과 없음</td></tr>'

    status = "스캔 중..." if scanning else (f"마지막 스캔: {ts} ({selected_cidr})" if ts else f"대기 중 ({selected_cidr})")
    error_html = f'<p class="error">에러: {html.escape(error)}</p>' if error else ""
    count = f"{len(data)}대 발견" if data is not None else ""

    progress_pct = max(0, min(100, round(progress)))
    progressbar_html = f"""
<div class="progressbar" style="display:flex;">
  <span class="progressbar-label">스캔 중... {progress_pct}%</span>
  <div class="progressbar-track"><div class="progressbar-fill" style="width:{progress_pct}%;"></div></div>
</div>""" if scanning else ""

    return f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8">
<title>네트워크 기기/포트 대시보드</title>
<meta http-equiv="refresh" content="5">
<style>
  body {{ font-family: -apple-system, sans-serif; background:#0b0f14; color:#e6edf3; margin:0; padding:24px; }}
  h1 {{ font-size:20px; margin-bottom:4px; }}
  .status {{ color:#8b949e; font-size:13px; margin-bottom:16px; }}
  .error {{ color:#f85149; }}
  .tabs {{ display:flex; gap:4px; margin: 12px 0 16px; border-bottom:1px solid #21262d; }}
  .tab {{
    color:#8b949e; text-decoration:none; font-size:13px; font-family: ui-monospace, monospace;
    padding:8px 14px; border:1px solid transparent; border-bottom:none; border-radius:6px 6px 0 0;
  }}
  .tab:hover {{ color:#e6edf3; background:#161b22; }}
  .tab.active {{ color:#58a6ff; background:#161b22; border-color:#30363d; }}
  table {{ width:100%; border-collapse: collapse; }}
  th, td {{ text-align:left; padding:8px 12px; border-bottom:1px solid #21262d; font-size:13px; vertical-align:top; }}
  th {{ color:#8b949e; font-weight:600; text-transform:uppercase; font-size:11px; }}
  .ip {{ font-family: ui-monospace, monospace; color:#58a6ff; }}
  .port {{ display:inline-block; background:#161b22; border:1px solid #30363d; border-radius:6px;
           padding:2px 8px; margin:2px; font-family: ui-monospace, monospace; }}
  .port small {{ color:#8b949e; margin-left:4px; }}
  .none, .empty {{ color:#8b949e; font-style: italic; }}
  button {{ background:#238636; color:white; border:none; padding:8px 16px; border-radius:6px; cursor:pointer; font-size:13px; }}
  form {{ margin-bottom: 16px; }}
  .progressbar {{
    position: fixed; top:16px; right:16px; z-index:10;
    display:flex; flex-direction:column; align-items:flex-end; gap:4px;
    background:#161b22; border:1px solid #30363d; border-radius:8px;
    padding:8px 12px; font-size:12px; color:#8b949e;
  }}
  .progressbar-track {{ width:160px; height:6px; background:#21262d; border-radius:4px; overflow:hidden; }}
  .progressbar-fill {{ height:100%; background:#58a6ff; transition:width 0.3s ease; }}
</style>
</head>
<body>
{progressbar_html}
<h1>네트워크 기기 / 포트 대시보드</h1>
<div class="tabs">{tabs_html}</div>
<div class="status">{status} · {count}</div>
{error_html}
<form method="get" action="/scan"><input type="hidden" name="range" value="{html.escape(selected_cidr)}"><button type="submit">이 대역 다시 스캔</button></form>
<table>
<thead><tr><th>IP</th><th>Hostname</th><th>MAC</th><th>Vendor</th><th>Open Ports (top {TOP_PORTS})</th></tr></thead>
<tbody>
{rows}
</tbody>
</table>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        default_range = KNOWN_RANGES[0] if KNOWN_RANGES else None
        range_param = unquote(qs["range"][0]) if "range" in qs else default_range

        if parsed.path == "/scan":
            if range_param is not None:
                do_scan_async(range_param)
            self.send_response(303)
            location = f"/?range={quote(range_param, safe='')}" if range_param else "/"
            self.send_header("Location", location)
            self.end_headers()
            return
        if parsed.path == "/":
            body = render_html(range_param).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


def main():
    if not KNOWN_RANGES:
        print("경고: 네트워크 대역을 하나도 탐지하지 못했습니다 (Wi-Fi/이더넷 연결 확인).")
        print("서버는 띄우지만 스캔할 대역이 없는 상태입니다. 네트워크가 붙으면 재시작하세요.")
    else:
        print(f"탐지된 대역: {', '.join(KNOWN_RANGES)}")
        print(f"초기 스캔 시작: {KNOWN_RANGES[0]}")
        do_scan_async(KNOWN_RANGES[0])
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"http://localhost:{PORT} 에서 서비스 중 (Ctrl+C로 종료)")
    server.serve_forever()


if __name__ == "__main__":
    main()
