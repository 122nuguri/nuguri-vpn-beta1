"""nuguri-vpn-beta: 선택한 브라우저만 VPN(WireGuard .conf / GitHub 무료 서버)으로 우회. 엔진: sing-box.exe."""
import base64, collections, concurrent.futures, ctypes, hashlib, io, ipaddress, json, os, queue, re, socket, subprocess, sys, tempfile, threading, time
import tkinter as tk, urllib.request, urllib.parse, zipfile, winreg
import pystray
from PIL import Image, ImageDraw, ImageTk
from ctypes import wintypes
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

APP = "nuguri-vpn-beta"
FROZEN = getattr(sys, "frozen", False)
BASE = Path(getattr(sys, "_MEIPASS", None) or Path(__file__).resolve().parent)   # exe: 번들 폴더 / 개발: 스크립트 폴더
EXE_DIR = Path(sys.executable).parent if FROZEN else BASE
DATA = Path(os.environ.get("APPDATA", str(Path.home()))) / APP                   # 설정/로그 폴더
SINGBOX_VERSION = "1.14.3"      # 검증된 버전 고정 (OpenCW와 동일)
SINGBOX_SHA256 = ""             # 다운로드 zip의 SHA256. 채우면 불일치 시 설치 거부 (로그에 해시가 출력됨)
FEED = "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/singbox-{}.json"
BEST_FEED = "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt"
ALLOWED = {"vless", "hysteria2", "shadowsocks", "trojan", "vmess"}
MAX_SOURCE2 = 300   # 두 번째 저장소는 우선 상위 300개만 파싱해 시작 시간을 제한
MAX_TRY, MAX_TRY_COUNTRY, PAR, PING_SEC, FAIL_LIMIT = 40, 40, 4, 5, 3   # 기본/국가 전용 검증 후보 수 / 동시 검증 수 / 핑 주기 / 연속 실패 허용
MAX_AUTO_FAILOVERS = 5  # 자동 서버 전환 한도: 무한 재시도 방지
KS_RULE = APP + "-killswitch"
NOWIN = 0x08000000
BROWSERS = {  # 이름: (exe, ProgramFiles/ProgramFiles(x86)/LocalAppData 아래 상대경로)
    "Chrome": ("chrome.exe", r"Google\Chrome\Application\chrome.exe"),
    "Edge": ("msedge.exe", r"Microsoft\Edge\Application\msedge.exe"),
    "Brave": ("brave.exe", r"BraveSoftware\Brave-Browser\Application\brave.exe"),
    "Firefox": ("firefox.exe", r"Mozilla Firefox\firefox.exe"),
    "Whale": ("whale.exe", r"Naver\Naver Whale\Application\whale.exe"),
    "Vivaldi": ("vivaldi.exe", r"Vivaldi\Application\vivaldi.exe"),
}
COUNTRY_NAMES = {'US': '미국 (US)', 'JP': '일본 (JP)', 'DE': '독일 (DE)', 'VN': '베트남 (VN)', 'TH': '태국 (TH)', 'ID': '인도네시아 (ID)', 'SG': '싱가포르 (SG)', 'KR': '대한민국 (KR)', 'TW': '대만 (TW)', 'HK': '홍콩 (HK)', 'GB': '영국 (GB)', 'FR': '프랑스 (FR)', 'NL': '네덜란드 (NL)', 'BE': '벨기에 (BE)', 'CH': '스위스 (CH)', 'AT': '오스트리아 (AT)', 'IT': '이탈리아 (IT)', 'ES': '스페인 (ES)', 'PT': '포르투갈 (PT)', 'SE': '스웨덴 (SE)', 'NO': '노르웨이 (NO)', 'FI': '핀란드 (FI)', 'DK': '덴마크 (DK)', 'PL': '폴란드 (PL)', 'CZ': '체코 (CZ)', 'SK': '슬로바키아 (SK)', 'HU': '헝가리 (HU)', 'RO': '루마니아 (RO)', 'BG': '불가리아 (BG)', 'GR': '그리스 (GR)', 'UA': '우크라이나 (UA)', 'TR': '튀르키예 (TR)', 'RU': '러시아 (RU)', 'KZ': '카자흐스탄 (KZ)', 'IN': '인도 (IN)', 'PK': '파키스탄 (PK)', 'BD': '방글라데시 (BD)', 'NP': '네팔 (NP)', 'LK': '스리랑카 (LK)', 'MY': '말레이시아 (MY)', 'PH': '필리핀 (PH)', 'KH': '캄보디아 (KH)', 'LA': '라오스 (LA)', 'MM': '미얀마 (MM)', 'CN': '중국 (CN)', 'AE': '아랍에미리트 (AE)', 'SA': '사우디아라비아 (SA)', 'IL': '이스라엘 (IL)', 'IR': '이란 (IR)', 'IQ': '이라크 (IQ)', 'EG': '이집트 (EG)', 'ZA': '남아프리카공화국 (ZA)', 'NG': '나이지리아 (NG)', 'KE': '케냐 (KE)', 'AU': '호주 (AU)', 'NZ': '뉴질랜드 (NZ)', 'CA': '캐나다 (CA)', 'MX': '멕시코 (MX)', 'BR': '브라질 (BR)', 'AR': '아르헨티나 (AR)', 'CL': '칠레 (CL)', 'CO': '콜롬비아 (CO)', 'PE': '페루 (PE)', 'CR': '코스타리카 (CR)', 'PA': '파나마 (PA)', 'DO': '도미니카공화국 (DO)', 'IS': '아이슬란드 (IS)', 'IE': '아일랜드 (IE)', 'LU': '룩셈부르크 (LU)', 'HR': '크로아티아 (HR)', 'SI': '슬로베니아 (SI)', 'RS': '세르비아 (RS)', 'BA': '보스니아 헤르체고비나 (BA)', 'AL': '알바니아 (AL)', 'MK': '북마케도니아 (MK)', 'EE': '에스토니아 (EE)', 'LV': '라트비아 (LV)', 'LT': '리투아니아 (LT)', 'MD': '몰도바 (MD)', 'GE': '조지아 (GE)', 'AM': '아르메니아 (AM)', 'AZ': '아제르바이잔 (AZ)', 'UZ': '우즈베키스탄 (UZ)', 'KG': '키르기스스탄 (KG)', 'MN': '몽골 (MN)', 'AF': '아프가니스탄 (AF)', 'ET': '에티오피아 (ET)', 'GH': '가나 (GH)', 'MA': '모로코 (MA)', 'TN': '튀니지 (TN)', 'DZ': '알제리 (DZ)', 'QA': '카타르 (QA)', 'KW': '쿠웨이트 (KW)', 'OM': '오만 (OM)', 'BH': '바레인 (BH)', 'JO': '요르단 (JO)', 'LB': '레바논 (LB)', 'PS': '팔레스타인 (PS)', 'CY': '키프로스 (CY)'}
COUNTRY_LABELS = list(COUNTRY_NAMES.values())
COUNTRY_CODE_BY_LABEL = {v: k for k, v in COUNTRY_NAMES.items()}

DEFAULTS = {"browser": "", "custom": {}, "mode": "feed", "country": "US", "conf": "", "ks": False,
            "sysdns": False, "pin": False, "tray": False, "auto": False, "country_only": False, "dark": False, "win_start": False, "last": ""}

# ---------- 설정 / 로그 ----------
def load_settings() -> dict:
    try: return {**DEFAULTS, **json.loads((DATA / "settings.json").read_text("utf-8"))}
    except Exception: return dict(DEFAULTS)

def save_settings(d: dict):
    try: DATA.mkdir(parents=True, exist_ok=True); (DATA / "settings.json").write_text(json.dumps(d, ensure_ascii=False, indent=1), "utf-8")
    except OSError: pass

def file_log(msg: str):
    try:
        DATA.mkdir(parents=True, exist_ok=True); p = DATA / "app.log"
        if p.exists() and p.stat().st_size > (1 << 20): p.replace(DATA / "app.old.log")
        with open(p, "a", encoding="utf-8") as f: f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except OSError: pass

# ---------- 유틸 ----------
def installed_browsers() -> dict:
    roots = [os.environ.get(k, "") for k in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA")]
    out = {}
    for n, (e, rel) in BROWSERS.items():
        for r in roots:
            if r and os.path.isfile(os.path.join(r, rel)): out[n] = (e, os.path.join(r, rel)); break
    return out

def is_admin() -> bool: return bool(ctypes.windll.shell32.IsUserAnAdmin())

_ports, _plock = set(), threading.Lock()
def free_port() -> int:
    while True:
        with socket.socket() as s: s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]
        with _plock:
            if p not in _ports: _ports.add(p); return p

def resolve4(host: str) -> str:
    ip = socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
    if not ipaddress.ip_address(ip).is_global: raise ValueError(f"비공인 IP: {host}")
    return ip

def par_map(fn, items, workers=32, timeout=15) -> dict:
    """items를 병렬 처리. timeout 내 끝난 결과만 {item: 결과}로 반환 (예외/지연 항목은 제외)."""
    items = list(items); q = queue.Queue(); res = {}
    for i in items: q.put(i)
    def work():
        while True:
            try: i = q.get_nowait()
            except queue.Empty: return
            try: res[i] = fn(i)
            except Exception: pass
    ts = [threading.Thread(target=work, daemon=True) for _ in range(min(workers, len(items)))]
    for t in ts: t.start()
    end = time.time() + timeout
    for t in ts: t.join(max(0, end - time.time()))
    return dict(res)

def native_ipv6() -> bool:  # PC가 자체 IPv6 인터넷을 쓰는지 (패킷은 보내지 않음)
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.connect(("2001:4860:4860::8888", 53)); a = ipaddress.ip_address(s.getsockname()[0].split("%")[0])
        return a in ipaddress.ip_network("2000::/3") and a not in ipaddress.ip_network("2001::/32")
    except (OSError, ValueError): return False

def browser_running(exe: str) -> bool:
    try:
        out = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {exe}", "/NH"], capture_output=True, text=True,
                             errors="replace", creationflags=NOWIN, timeout=8).stdout
        return exe.lower() in out.lower()
    except Exception: return False

def killswitch(on: bool, path: str = "") -> bool:
    """Windows 방화벽 규칙을 설정한다. True는 요청한 작업이 성공했음을 뜻한다."""
    try:
        subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={KS_RULE}"],
                       capture_output=True, text=True, creationflags=NOWIN, timeout=8)
        if not on:
            return not killswitch_active()
        if not path or not os.path.isfile(path):
            return False
        r = subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={KS_RULE}",
                            "dir=out", "action=block", f"program={path}", "enable=yes"],
                           capture_output=True, text=True, creationflags=NOWIN, timeout=8)
        return r.returncode == 0 and killswitch_active()
    except Exception:
        return False

def killswitch_active() -> bool:
    """현재 방화벽에 앱 전용 킬스위치 규칙이 있는지 확인한다."""
    try:
        r = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule", f"name={KS_RULE}", "verbose"],
                           capture_output=True, text=True, errors="replace", creationflags=NOWIN, timeout=8)
        return r.returncode == 0 and KS_RULE.lower() in (r.stdout or "").lower()
    except Exception:
        return False

def make_job():  # 부모가 죽으면 sing-box도 종료 → TUN/라우팅 자동 복구
    k = ctypes.windll.kernel32
    k.CreateJobObjectW.restype = wintypes.HANDLE
    k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    class B(ctypes.Structure):
        _fields_ = [("a", ctypes.c_int64), ("b", ctypes.c_int64), ("LimitFlags", wintypes.DWORD),
                    ("c", ctypes.c_size_t), ("d", ctypes.c_size_t), ("e", wintypes.DWORD),
                    ("f", ctypes.c_size_t), ("g", wintypes.DWORD), ("h", wintypes.DWORD)]
    class E(ctypes.Structure):
        _fields_ = [("Basic", B), ("io", ctypes.c_uint64 * 6), ("m", ctypes.c_size_t * 4)]
    h = k.CreateJobObjectW(None, None); i = E(); i.Basic.LimitFlags = 0x2000
    k.SetInformationJobObject(h, 9, ctypes.byref(i), ctypes.sizeof(i)); return h

# ---------- 아이콘 ----------
ICON_FILES = {"idle": "tray_off.png", "connecting": "tray_connecting.png", "connected": "tray_on.png"}

def load_png(name: str, fallback=(110, 110, 110)) -> Image.Image:
    """우선순위: exe 옆 assets(사용자 교체용) → 번들 기본값 → 자동 생성."""
    for d in ([EXE_DIR / "assets"] if FROZEN else []) + [BASE / "assets"]:
        try: return Image.open(d / name).convert("RGBA")
        except Exception: continue
    im = Image.new("RGBA", (64, 64), (0, 0, 0, 0)); ImageDraw.Draw(im).ellipse((2, 2, 62, 62), fill=fallback); return im

def make_icon(state: str) -> Image.Image:
    return load_png(ICON_FILES.get(state, "tray_off.png")).resize((64, 64), Image.LANCZOS)

def single_instance() -> bool:
    global _mutex
    _mutex = ctypes.windll.kernel32.CreateMutexW(None, False, "Global\\" + APP)
    return ctypes.windll.kernel32.GetLastError() != 183

# ---------- sing-box 설치 ----------
def sing_path() -> Path:
    for p in (EXE_DIR / "sing-box.exe", BASE / "sing-box.exe", DATA / "sing-box.exe"):
        if p.exists(): return p
    return DATA / "sing-box.exe"

def ensure_singbox(log=print):
    if sing_path().exists(): return
    api = f"https://api.github.com/repos/SagerNet/sing-box/releases/tags/v{SINGBOX_VERSION}"
    rel = json.loads(urllib.request.urlopen(urllib.request.Request(api, headers={"User-Agent": "SplitVPN"}), timeout=15).read())
    url = next(a["browser_download_url"] for a in rel["assets"]
               if a["name"].endswith("windows-amd64.zip") and "legacy" not in a["name"])
    blob = urllib.request.urlopen(url, timeout=120).read()
    h = hashlib.sha256(blob).hexdigest(); log(f"sing-box {SINGBOX_VERSION} zip sha256={h}")
    if SINGBOX_SHA256 and h.lower() != SINGBOX_SHA256.lower(): raise RuntimeError("sing-box SHA256 불일치 - 설치 중단")
    z = zipfile.ZipFile(io.BytesIO(blob)); DATA.mkdir(parents=True, exist_ok=True)
    (DATA / "sing-box.exe").write_bytes(z.read(next(n for n in z.namelist() if n.endswith("sing-box.exe"))))

# ---------- 서버 후보 ----------
def ckey(o: dict) -> str: return hashlib.sha1(json.dumps(o, sort_keys=True).encode()).hexdigest()[:16]

def parse_conf(text: str) -> dict:
    sec, d = None, {"interface": {}, "peer": {}}
    for line in text.splitlines():
        line = re.split(r"[#;]", line)[0].strip()
        if not line: continue
        if line.startswith("["): sec = line.strip("[]").lower(); continue
        if "=" in line and sec in d:
            k, v = line.split("=", 1); d[sec][k.strip().lower()] = v.strip()
    i, p = d["interface"], d["peer"]
    pk = i.get("privatekey", "")
    if not pk or set(pk) <= {"*", "x", "X"}:
        raise ValueError("PrivateKey가 마스킹(****)되어 있습니다. 로그인 후 실제 키가 포함된 .conf를 받으세요")
    for name, k in (("PrivateKey", pk), ("PublicKey", p.get("publickey"))):
        try: ok = len(base64.b64decode(k or "")) == 32
        except Exception: ok = False
        if not ok: raise ValueError(f"{name} 형식이 잘못되었습니다 (44자 base64여야 함)")
    host, port = p["endpoint"].rsplit(":", 1)
    ip = resolve4(host.strip("[]"))
    addrs = [a.strip() if "/" in a else a.strip() + "/32" for a in i["address"].split(",") if a.strip()]
    peer = {"address": ip, "port": int(port), "public_key": p["publickey"],
            "allowed_ips": ["0.0.0.0/0"], "persistent_keepalive_interval": 25}
    if p.get("presharedkey"): peer["pre_shared_key"] = p["presharedkey"]
    ep = {"type": "wireguard", "tag": "vpn", "system": False, "name": "splitvpn-wg",
          "mtu": int(i.get("mtu", 1408)), "address": addrs, "private_key": pk, "peers": [peer]}
    return {"vpn": ep, "ep": True, "ip": ip, "label": f"WireGuard {host}", "proto": "wireguard", "tcp": None, "key": ckey(ep)}

def fetch_feed(country: str) -> list:
    req = urllib.request.Request(FEED.format(country.upper()), headers={"User-Agent": "SplitVPN"})
    data = json.loads(urllib.request.urlopen(req, timeout=10).read(5 << 20))
    raw = []
    for o in data.get("outbounds", []):
        if not isinstance(o, dict) or o.get("type") not in ALLOWED or "plugin" in o: continue
        if (o.get("tls") or {}).get("insecure"): continue
        if (o.get("transport") or {}).get("type") not in (None, "ws"): continue
        if not isinstance(o.get("server"), str) or not isinstance(o.get("server_port"), int): continue
        raw.append(o)
    ips = par_map(resolve4, {o["server"] for o in raw}, 32, 15)      # DNS 병렬 조회
    out, seen = [], set()
    for o in raw:
        host, ip = o["server"], ips.get(o["server"])
        key = ckey(o)
        if not ip or key in seen: continue
        seen.add(key)
        o = {k: v for k, v in o.items() if k not in ("detour", "domain_resolver")}
        o["tag"], o["server"] = "vpn", ip
        if o.get("tls") is not None and not o["tls"].get("server_name"): o["tls"]["server_name"] = host
        out.append({"vpn": o, "ep": False, "ip": ip, "label": f"{o['type']} {host}:{o['server_port']}",
                    "proto": o["type"], "tcp": None, "key": key})
    return out

def _b64decode_text(value: str) -> str:
    value = value.strip()
    value += "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value.encode()).decode("utf-8", "replace")

def _tls_from_query(q: dict, security: str = "") -> dict:
    tls = {}
    sni = (q.get("sni") or q.get("peer") or [""])[0]
    if security.lower() in ("tls", "reality") or sni or (q.get("security") or [""])[0].lower() in ("tls", "reality"):
        tls["enabled"] = True
        if sni: tls["server_name"] = sni
        fp = (q.get("fp") or [""])[0]
        if fp: tls["utls"] = {"enabled": True, "fingerprint": fp}
        if security.lower() == "reality" or (q.get("security") or [""])[0].lower() == "reality":
            pk = (q.get("pbk") or q.get("publickey") or q.get("publicKey") or [""])[0]
            sid = (q.get("sid") or q.get("shortid") or q.get("shortId") or [""])[0]
            if not pk: raise ValueError("Reality 링크에 public key가 없음")
            tls["reality"] = {"enabled": True, "public_key": pk, "short_id": sid}
    return tls

def parse_subscription_uri(line: str):
    """v2ray-config의 URI 한 줄을 sing-box outbound 후보로 변환. 지원하지 않는 URI는 건너뜀."""
    line = line.strip()
    if not line or line.startswith("#"): return None
    try:
        u = urllib.parse.urlsplit(line)
        proto = u.scheme.lower()
        if proto not in ALLOWED: return None
        name = urllib.parse.unquote(u.fragment)[:100] or f"{proto} node"
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        def qv(*keys, default=""):
            for k in keys:
                if q.get(k): return q[k][0]
            return default
        if proto == "vmess":
            raw = u.netloc or u.path
            obj = json.loads(_b64decode_text(raw))
            host, port = str(obj.get("add", "")), int(obj.get("port", 0))
            uid = str(obj.get("id", "")); aid = int(obj.get("aid", 0) or 0)
            if not host or not port or not uid: return None
            security = str(obj.get("tls", ""))
            tls = {"enabled": True, "server_name": str(obj.get("sni") or obj.get("host") or host)} if security.lower() == "tls" else {}
            if obj.get("fp"): tls["utls"] = {"enabled": True, "fingerprint": obj["fp"]}
            outbound = {"type": "vmess", "tag": "vpn", "server": host, "server_port": port,
                        "uuid": uid, "security": str(obj.get("scy") or "auto"), "alter_id": aid}
            if bool(obj.get("allowInsecure", False)): return None
            if tls: outbound["tls"] = tls
            net = str(obj.get("net") or "tcp").lower()
            if net == "ws":
                outbound["transport"] = {"type": "ws", "path": str(obj.get("path") or "/")}
                if obj.get("host"): outbound["transport"]["headers"] = {"Host": str(obj["host"])}
            elif net != "tcp": return None
        else:
            host = u.hostname
            port = u.port
            if not host or not port: return None
            user = urllib.parse.unquote(u.username or "")
            password = urllib.parse.unquote(u.password or "")
            security = qv("security", default="tls" if proto in ("trojan", "hysteria2") else "")
            tls = _tls_from_query(q, security)
            net = qv("type", default="tcp").lower()
            outbound = {"type": proto, "tag": "vpn", "server": host, "server_port": int(port)}
            if proto == "vless":
                if not user: return None
                outbound["uuid"] = user
                outbound["flow"] = qv("flow")
                if qv("encryption", default="none") not in ("", "none"): return None
            elif proto == "trojan":
                if not user: return None
                outbound["password"] = user
            elif proto == "hysteria2":
                pw = password or user
                if not pw: return None
                outbound["password"] = pw
            elif proto == "shadowsocks":
                # SS URI can be SIP002 userinfo or base64(method:password) in authority.
                method, pw = user, password
                if not pw and method:
                    try:
                        decoded = _b64decode_text(method)
                        if ":" in decoded: method, pw = decoded.split(":", 1)
                    except Exception: pass
                if not method:
                    decoded = _b64decode_text(u.netloc.split("@")[0])
                    if ":" not in decoded: return None
                    method, pw = decoded.split(":", 1)
                if not method or not pw: return None
                outbound["method"], outbound["password"] = method, pw
            if tls: outbound["tls"] = tls
            if net == "ws":
                path = qv("path", default="/")
                transport = {"type": "ws", "path": path}
                ws_host = qv("host")
                if ws_host: transport["headers"] = {"Host": ws_host}
                outbound["transport"] = transport
            elif net not in ("", "tcp"): return None
        # Insecure TLS is deliberately not imported.
        if qv("allowInsecure", "insecure", default="0").lower() in ("1", "true", "yes"): return None
        if outbound.get("tls", {}).get("insecure"): return None
        key = ckey(outbound)
        return {"vpn": outbound, "ep": False, "ip": "", "label": f"{proto} {name}",
                "proto": proto, "tcp": None, "key": key, "_host": host}
    except Exception:
        return None

def fetch_best_feed() -> list:
    req = urllib.request.Request(BEST_FEED, headers={"User-Agent": "nuguri-vpn-beta"})
    body = urllib.request.urlopen(req, timeout=20).read(8 << 20).decode("utf-8", "replace")
    out, seen = [], set()
    for line in body.splitlines():
        c = parse_subscription_uri(line)
        if not c: continue
        if c["key"] in seen: continue
        seen.add(c["key"]); out.append(c)
        if len(out) >= MAX_SOURCE2: break
    hosts = {c["_host"] for c in out}
    ips = par_map(resolve4, hosts, 48, 15)
    valid = []
    for c in out:
        host = c.pop("_host", "")
        ip = ips.get(host)
        if not ip: continue
        c["vpn"]["server"] = ip
        if c["vpn"].get("tls") is not None and not c["vpn"]["tls"].get("server_name"):
            c["vpn"]["tls"]["server_name"] = host
        c["ip"] = ip
        c["key"] = ckey(c["vpn"])
        valid.append(c)
    return valid

def fetch_all_feeds(country: str, log=None, country_only: bool = False) -> list:
    """두 저장소를 병합하거나, 국가 전용 모드에서는 선택 국가 피드만 사용."""
    out, seen = [], set()
    sources = [("Au1rxx 국가별", lambda: fetch_feed(country))]
    if not country_only:
        sources.append(("morpheusadam best", fetch_best_feed))
    for label, fn in sources:
        try:
            items = fn()
            added = 0
            for c in items:
                # 동일 outbound는 한 번만 유지. 설정이 다른 동일 endpoint는 별도 후보로 남김.
                k = ckey(c["vpn"])
                if k in seen: continue
                seen.add(k); c["key"] = k; out.append(c); added += 1
            if log: log(f"{label}: {len(items)}개 수집, 중복 제외 후 {added}개 추가")
        except Exception as e:
            if log: log(f"{label} 수집 실패: {e}")
    if not out: raise RuntimeError("두 서버 목록 모두 가져오지 못했습니다")
    return out

def tcp_ms(c: dict):
    if c["proto"] in ("hysteria2", "wireguard"): return None   # UDP: TCP 측정 불가
    s = time.perf_counter(); socket.create_connection((c["ip"], c["vpn"]["server_port"]), 1.5).close()
    return (time.perf_counter() - s) * 1000

def rank(cands: list) -> list:  # TCP 지연 순 (측정 불가/실패는 뒤쪽)
    for i, ms in par_map(lambda i: tcp_ms(cands[i]), range(len(cands)), 48, 6).items(): cands[i]["tcp"] = ms
    return sorted(cands, key=lambda c: (c["tcp"] is None, c["tcp"] or 0))

def udp_ok(c: dict) -> bool:  # 이 노드가 UDP를 중계할 수 있는가 (아니면 QUIC을 막아 TCP로 빠르게 폴백)
    return c["proto"] in ("wireguard", "hysteria2", "shadowsocks") or (c["proto"] == "vless" and not c["vpn"].get("transport"))

# ---------- sing-box ----------
def build_config(c: dict, exe: str, probe_port: int, tun: bool, o: dict) -> dict:
    regex = r"(?i)(^|[\\/])" + re.escape(exe) + "$"
    rules = [{"inbound": ["probe"], "action": "route", "outbound": "vpn"}]
    # DNS를 sing-box가 직접 처리(VPN 경유 TCP DNS): 브라우저 자체 DNS는 기본 적용, sysdns면 모든 프로그램
    rules.append({"port": 53, "action": "hijack-dns"} if o.get("sysdns")
                 else {"process_path_regex": [regex], "port": 53, "action": "hijack-dns"})
    if o.get("ipv6"): rules.append({"process_path_regex": [regex], "ip_version": 6, "action": "reject"})   # IPv6 누수 차단
    if not udp_ok(c): rules.append({"process_path_regex": [regex], "network": "udp", "port": 443, "action": "reject"})  # QUIC 즉시 폴백
    rules.append({"process_path_regex": [regex], "action": "route", "outbound": "vpn"})
    cfg = {"log": {"level": "warn"},
           "dns": {"servers": [{"type": "local", "tag": "local"},
                               {"type": "tcp", "tag": "remote", "server": "1.1.1.1", "detour": "vpn"}], "final": "remote"},
           "inbounds": [{"type": "mixed", "tag": "probe", "listen": "127.0.0.1", "listen_port": probe_port}],
           "outbounds": [{"type": "direct", "tag": "direct"}],
           "route": {"rules": rules, "final": "direct", "auto_detect_interface": True, "default_domain_resolver": "local"}}
    if c["ep"]: cfg["endpoints"] = [c["vpn"]]
    else: cfg["outbounds"].append(c["vpn"])
    if tun:
        addr = ["172.31.255.1/30"] + (["fdfe:dcba:9876::1/126"] if o.get("ipv6") else [])
        cfg["inbounds"].append({"type": "tun", "tag": "tun-in", "interface_name": "SplitVPN", "address": addr,
            "mtu": 1400, "auto_route": True, "strict_route": False, "stack": "system",
            "route_exclude_address": [c["ip"] + "/32"]})
    return cfg

class Engine:
    """sing-box 프로세스 1개. stop()은 진행 중인 start()를 취소하고 항상 프로세스를 정리한다."""
    def __init__(self, job, log): self.job, self.log, self.proc, self.cancel, self.lock = job, log, None, False, threading.Lock()

    def start(self, cfg: dict, port: int) -> bool:
        with self.lock:
            if self.cancel: return False
            f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
            json.dump(cfg, f); f.close()
            try:
                self.proc = subprocess.Popen([str(sing_path()), "run", "-c", f.name], creationflags=NOWIN, stdout=subprocess.PIPE,
                                             stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
                ctypes.windll.kernel32.AssignProcessToJobObject(self.job, int(self.proc._handle))
                threading.Thread(target=self._pump, args=(self.proc,), daemon=True).start()
                for _ in range(60):
                    if self.cancel or self.proc.poll() is not None: return False
                    try: socket.create_connection(("127.0.0.1", port), 0.2).close(); return True
                    except OSError: time.sleep(0.1)
                return False
            finally:
                try: os.unlink(f.name)       # 설정(개인키 포함)은 읽힌 직후 삭제
                except OSError: pass

    def _pump(self, p):
        for line in p.stdout: self.log("engine: " + line.strip())

    def alive(self) -> bool: return self.proc is not None and self.proc.poll() is None

    def stop(self):
        self.cancel = True
        with self.lock:
            p, self.proc = self.proc, None
            if p and p.poll() is None:
                p.terminate()
                try: p.wait(5)
                except subprocess.TimeoutExpired: p.kill()

def probe(port: int) -> dict:  # 터널 경유 출구 IP/국가/지연
    op = urllib.request.build_opener(urllib.request.ProxyHandler({"https": f"http://127.0.0.1:{port}"}))
    s = time.perf_counter()
    body = op.open("https://www.cloudflare.com/cdn-cgi/trace", timeout=8).read(4096).decode()
    kv = dict(l.split("=", 1) for l in body.splitlines() if "=" in l)
    return {"ip": kv.get("ip", "?"), "loc": kv.get("loc", "?"), "ms": (time.perf_counter() - s) * 1000}

def ping(port: int) -> float:  # 터널 경유 왕복 지연(ms)
    op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}"}))
    s = time.perf_counter(); op.open("http://cp.cloudflare.com/generate_204", timeout=4).read(16)
    return (time.perf_counter() - s) * 1000

# ---------- GUI ----------
class App(tk.Tk):
    def __init__(self):
        super().__init__(); self.title(APP); self.geometry("560x650"); self.resizable(False, False); self.tray = None
        self.log_expanded = False  # 기본은 3줄, 제목을 누르면 확장
        self._app_icon = ImageTk.PhotoImage(load_png("app.png").resize((64, 64), Image.LANCZOS)); self.iconphoto(True, self._app_icon)
        self.cfg = load_settings(); self.job, self.q = make_job(), queue.Queue()
        self.alock, self.gen, self.state = threading.Lock(), 0, "idle"
        self.pending, self.live, self.stopper, self.target, self.snap = set(), None, None, None, {}
        self.t0, self.tried, self.port = None, set(), 0
        self.pings, self.sent, self.lost = collections.deque(maxlen=120), 0, 0
        self.stats_lock = threading.Lock()
        self.test_stats = {"tested": 0, "passed": 0, "failed": collections.Counter()}
        self.failover_count = 0
        self.browsers = installed_browsers()
        for n, pth in self.cfg["custom"].items():
            if os.path.isfile(pth): self.browsers[n] = (os.path.basename(pth), pth)
        self.status, self.uptime = tk.StringVar(value="대기 중"), tk.StringVar(value="--:--:--")
        self.det = {k: tk.StringVar(value="-") for k in ("server", "relay", "exit", "tcp", "ping", "loss")}
        self.mode, self.conf = tk.StringVar(value=self.cfg["mode"]), tk.StringVar(value=self.cfg["conf"])
        saved_country = self.cfg.get("country", "US")
        self.country = tk.StringVar(value=COUNTRY_NAMES.get(saved_country, saved_country if saved_country in COUNTRY_LABELS else COUNTRY_NAMES["US"]))
        self.opt = {k: tk.BooleanVar(value=self.cfg[k]) for k in ("ks", "sysdns", "pin", "tray", "auto", "country_only", "dark", "win_start")}
        p = {"padx": 10, "pady": 4}
        f = ttk.LabelFrame(self, text="우회할 브라우저"); f.pack(fill="x", **p)
        self.cb = ttk.Combobox(f, state="readonly", values=list(self.browsers) + ["찾아보기..."]); self.cb.pack(side="left", fill="x", expand=True, padx=6, pady=6)
        if self.cfg["browser"] in self.browsers: self.cb.set(self.cfg["browser"])
        elif self.browsers: self.cb.current(0)
        self.cb.bind("<<ComboboxSelected>>", self.on_browser)
        f = ttk.LabelFrame(self, text="VPN 소스"); f.pack(fill="x", **p)
        r = ttk.Frame(f); r.pack(fill="x", anchor="w")
        ttk.Radiobutton(r, text="GitHub 무료 서버", variable=self.mode, value="feed").pack(side="left", padx=6)
        r = ttk.Frame(f); r.pack(fill="x", pady=(0, 3))
        ttk.Label(r, text="선택 국가").pack(side="left", padx=(10, 2))
        self.country_cb = ttk.Combobox(r, textvariable=self.country, width=23, state="readonly", values=COUNTRY_LABELS)
        self.country_cb.pack(side="left", padx=4)
        ttk.Button(r, text="국가 서버 핑 확인", command=self.check_country_ping).pack(side="left", padx=4)
        r = ttk.Frame(f); r.pack(fill="x", pady=4)
        ttk.Radiobutton(r, text=".conf 파일", variable=self.mode, value="conf").pack(side="left", padx=6)
        ttk.Entry(r, textvariable=self.conf).pack(side="left", fill="x", expand=True)
        ttk.Button(r, text="선택", command=self.pick_conf).pack(side="left", padx=4)
        # 설정은 목적에 따라 VPN 설정과 Windows 설정으로 분리
        f = ttk.LabelFrame(self, text="VPN 설정"); f.pack(fill="x", **p)
        vpn_options = (("ks", "킬스위치 (VPN 끊기면 브라우저 차단)"),
                       ("sysdns", "시스템 DNS 전체도 VPN 경유 (실험적)"),
                       ("pin", "마지막 성공 서버만 사용 (고정)"),
                       ("country_only", "선택 국가 서버만 검색 (상위 40개 검증)"))
        for n, (k, t) in enumerate(vpn_options):
            cmd = self.on_killswitch_toggle if k == "ks" else self.save
            ttk.Checkbutton(f, text=t, variable=self.opt[k], command=cmd, style="SplitVPN.VCheck.TCheckbutton").grid(row=n // 2, column=n % 2, sticky="w", padx=6, pady=2)
        ttk.Button(f, text="킬스위치 / DNS 설정 점검", command=self.security_check).grid(row=2, column=0, sticky="w", padx=6, pady=3)
        f = ttk.LabelFrame(self, text="Windows 설정"); f.pack(fill="x", **p)
        windows_options = (("tray", "시작 시 트레이로 실행", None),
                           ("auto", "시작 시 자동 연결", None),
                           ("dark", "다크 테마", self.apply_theme),
                           ("win_start", "Windows 로그인 시 자동 실행", self.apply_windows_startup))
        for n, (k, t, cmd) in enumerate(windows_options):
            ttk.Checkbutton(f, text=t, variable=self.opt[k], command=(lambda c=cmd: (c() if c else self.save())), style="SplitVPN.VCheck.TCheckbutton").grid(row=n // 2, column=n % 2, sticky="w", padx=6, pady=2)
        self.btn = ttk.Button(self, text="연결", command=self.toggle); self.btn.pack(fill="x", **p, ipady=8)
        f = ttk.LabelFrame(self, text="상태"); f.pack(fill="x", **p)
        for t, v in (("상태", self.status), ("연결 시간", self.uptime), ("서버", self.det["server"]), ("릴레이 IP", self.det["relay"]),
                     ("출구 IP", self.det["exit"]), ("릴레이 TCP", self.det["tcp"]), ("터널 핑", self.det["ping"]), ("패킷 손실", self.det["loss"])):
            r = ttk.Frame(f); r.pack(fill="x", padx=6); ttk.Label(r, text=t, width=10).pack(side="left"); ttk.Label(r, textvariable=v).pack(side="left")
        self.cv = tk.Canvas(f, height=44, bg="white", highlightthickness=0); self.cv.pack(fill="x", padx=6, pady=4)
        self.cv.bind("<Configure>", lambda _e: self.show_ping())
        # 패킷 손실 그래프 바로 아래에 최근 진행 로그 3줄 표시. 제목을 누르면 확장.
        self.log_panel = ttk.LabelFrame(self, text="로그 (최근 진행 과정 · 클릭하여 펼치기)")
        self.log_panel.pack(fill="x", padx=10, pady=(0, 8))
        self.log_panel.bind("<Button-1>", self.toggle_log)
        self.log_w = tk.Text(self.log_panel, height=3, state="disabled", wrap="none")
        self.log_w.pack(fill="x", padx=5, pady=4)
        self.log_w.bind("<Button-1>", self.toggle_log)
        self.protocol("WM_DELETE_WINDOW", self.hide_to_tray); self.after(200, self.pump)
        # 킬스위치가 저장되어 있으면 재실행 후에도 브라우저 차단을 유지한다.
        # 옵션이 꺼져 있거나 브라우저 경로를 찾지 못한 경우에만 잔존 규칙을 정리한다.
        selected_browser = self.sel()
        if self.opt["ks"].get() and selected_browser:
            threading.Thread(target=killswitch, args=(True, selected_browser[1]), daemon=True).start()
        else:
            threading.Thread(target=killswitch, args=(False,), daemon=True).start()
        self.apply_theme()
        self.apply_windows_startup(silent=True)
        if self.cfg["tray"]: self.after(300, self.hide_to_tray)
        if self.cfg["auto"]: self.after(1200, lambda: self.state == "idle" and self.toggle(auto=True))

    # --- 테마 / Windows 시작 옵션 ---
    def apply_theme(self):
        """Apply a consistent light/dark palette to ttk widgets and dropdowns."""
        dark = bool(self.opt["dark"].get())
        # Save the user's choice immediately; do not rely on a later window event.
        self.save()

        if dark:
            bg, fg = "#202124", "#e8eaed"
            panel, field, select = "#292a2d", "#303134", "#3c4043"
            button_bg, active_bg, border = "#3a3b3e", "#50545a", "#55575b"
            disabled_fg = "#92959a"
        else:
            bg, fg = "#f0f0f0", "#202124"
            panel, field, select = "#f0f0f0", "#ffffff", "#cce8ff"
            button_bg, active_bg, border = "#e6e6e6", "#d5d5d5", "#b8b8b8"
            disabled_fg = "#777777"

        style = ttk.Style(self)
        # Vista/Windows native controls ignore many custom colors. Use clam for
        # both modes so checkboxes, entries, buttons and dropdowns share a palette.
        try:
            if "clam" in style.theme_names():
                style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", background=bg, foreground=fg, fieldbackground=field,
                         bordercolor=border, troughcolor=panel, selectbackground=select,
                         selectforeground=fg, insertcolor=fg)
        style.configure("TFrame", background=bg)
        style.configure("TLabel", background=bg, foreground=fg)
        style.configure("TLabelframe", background=bg, foreground=fg, bordercolor=border)
        style.configure("TLabelframe.Label", background=bg, foreground=fg)
        # Draw our own checkbox indicator: the native Windows/ttk indicator can
        # look like an X on some themes. Use a clear V/check mark instead.
        # Transparent PNGs let the current theme background show through.
        if not hasattr(self, "_check_images"):
            def checkbox_image(checked):
                im = Image.new("RGBA", (16, 16), (0, 0, 0, 0))
                dr = ImageDraw.Draw(im)
                if checked:
                    dr.rounded_rectangle((1, 1, 14, 14), radius=2, fill="#2878d7", outline="#2878d7")
                    dr.line((4, 8, 7, 11, 12, 5), fill="#ffffff", width=2, joint="curve")
                else:
                    dr.rounded_rectangle((1, 1, 14, 14), radius=2, outline="#aeb4bd", width=1)
                return ImageTk.PhotoImage(im, master=self)
            self._check_images = (checkbox_image(False), checkbox_image(True))
            try:
                style.element_create("SplitVPN.VCheck.indicator", "image", self._check_images[0],
                                     ("selected", self._check_images[1]), border=0, sticky="")
            except tk.TclError:
                # The element may already exist if the theme is reapplied.
                pass
            style.layout("SplitVPN.VCheck.TCheckbutton", [
                ("Checkbutton.padding", {"sticky": "nswe", "children": [
                    ("SplitVPN.VCheck.indicator", {"side": "left", "sticky": ""}),
                    ("Checkbutton.focus", {"side": "left", "sticky": "w", "children": [
                        ("Checkbutton.label", {"sticky": "nswe"})
                    ]})
                ]})
            ])
        style.configure("SplitVPN.VCheck.TCheckbutton", background=bg, foreground=fg, padding=2)
        style.map("SplitVPN.VCheck.TCheckbutton",
                  background=[("active", bg)], foreground=[("disabled", disabled_fg)])
        style.configure("TRadiobutton", background=bg, foreground=fg, indicatorcolor=field, padding=2)
        style.map("TRadiobutton", background=[("active", bg)], foreground=[("disabled", disabled_fg)],
                  indicatorcolor=[("selected", "#4b91e2" if dark else "#1976d2"), ("active", select)])
        style.configure("TButton", background=button_bg, foreground=fg, bordercolor=border,
                        lightcolor=button_bg, darkcolor=button_bg, padding=(8, 4), focuscolor=select)
        style.map("TButton", background=[("disabled", panel), ("pressed", select), ("active", active_bg)],
                  foreground=[("disabled", disabled_fg)])
        style.configure("TEntry", fieldbackground=field, foreground=fg, insertcolor=fg,
                        bordercolor=border)
        style.map("TEntry", fieldbackground=[("readonly", field), ("disabled", panel)],
                  foreground=[("disabled", disabled_fg)])
        style.configure("TCombobox", fieldbackground=field, foreground=fg, background=button_bg,
                        arrowcolor=fg, bordercolor=border, lightcolor=button_bg, darkcolor=button_bg,
                        padding=3)
        style.map("TCombobox", fieldbackground=[("readonly", field), ("disabled", panel)],
                  foreground=[("readonly", fg), ("disabled", disabled_fg)],
                  background=[("readonly", button_bg), ("active", active_bg)])
        style.configure("Vertical.TScrollbar", background=button_bg, troughcolor=panel,
                        arrowcolor=fg, bordercolor=border)
        self.configure(bg=bg)

        # Text and canvas are classic Tk widgets, so set their colors explicitly.
        if hasattr(self, "log_w"):
            self.log_w.configure(bg=field, fg=fg, insertbackground=fg,
                                 selectbackground=select, selectforeground=fg,
                                 highlightbackground=border, highlightcolor=select)
        if hasattr(self, "cv"):
            self.cv.configure(bg=panel, highlightbackground=panel)

        # The readonly Combobox popup uses a classic Listbox on Tk; theme it too.
        for combo_name in ("cb", "country_cb"):
            combo = getattr(self, combo_name, None)
            if combo is not None:
                try:
                    popdown = self.tk.call("ttk::combobox::PopdownWindow", combo)
                    listbox = f"{popdown}.f.l"
                    self.tk.call(listbox, "configure", "-background", field,
                                 "-foreground", fg, "-selectbackground", select,
                                 "-selectforeground", fg, "-highlightbackground", border)
                except tk.TclError:
                    pass

        # Persist again after applying, so toggling the option survives restart.
        self.save()

    def apply_windows_startup(self, silent=False):
        enabled = self.opt["win_start"].get()
        try:
            if FROZEN:
                command = '"' + str(Path(sys.executable).resolve()) + '"'
            else:
                py = Path(sys.executable)
                pythonw = py.with_name("pythonw.exe")
                if not pythonw.exists(): pythonw = py
                command = '"' + str(pythonw.resolve()) + '" "' + str(Path(__file__).resolve()) + '"'
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE) as key:
                if enabled:
                    winreg.SetValueEx(key, APP, 0, winreg.REG_SZ, command)
                else:
                    try: winreg.DeleteValue(key, APP)
                    except FileNotFoundError: pass
            self.save()
        except Exception as ex:
            if not silent:
                messagebox.showerror("Windows 시작 옵션", f"Windows 시작 설정을 변경하지 못했습니다.\n{ex}")
                self.opt["win_start"].set(False)
                self.save()

    # --- 설정/입력 ---
    def save(self):
        self.cfg.update(browser=self.cb.get(), mode=self.mode.get(), conf=self.conf.get(),
                        country=COUNTRY_CODE_BY_LABEL.get(self.country.get(), self.country.get()),
                        **{k: v.get() for k, v in self.opt.items()}); save_settings(self.cfg)

    def pick_conf(self):
        p = filedialog.askopenfilename(filetypes=[("WireGuard", "*.conf")])
        if p: self.conf.set(p); self.mode.set("conf")

    def on_browser(self, _):
        if self.cb.get() != "찾아보기...": return
        p = filedialog.askopenfilename(filetypes=[("실행 파일", "*.exe")])
        if not p: return self.cb.set("")
        n = os.path.basename(p); self.browsers[n] = (n, p); self.cfg["custom"][n] = p
        self.cb["values"] = list(self.browsers) + ["찾아보기..."]; self.cb.set(n)

    def sel(self): return self.browsers.get(self.cb.get())      # (exe, path) | None

    def check_country_ping(self):
        country = COUNTRY_CODE_BY_LABEL.get(self.country.get(), self.country.get())
        target = self.sel()
        if not target:
            return messagebox.showwarning("알림", "먼저 우회할 브라우저를 선택하세요.")
        if not sing_path().exists():
            return messagebox.showwarning("알림", "먼저 연결 버튼을 눌러 sing-box를 설치한 뒤 다시 시도하세요.")
        self.log(f"{country} 국가 서버 실제 연결 검사 시작")
        self.q.put(("status", f"{country} 서버 사용 가능 여부 검사 중..."))
        def work():
            gen = self.gen
            try:
                raw = fetch_feed(country)
                self.log(f"{country}: {len(raw)}개 후보 수집, 실제 VPN 연결 검사 준비")
                if not raw:
                    self.q.put(("warn", f"{country} 국가 피드에서 서버 후보를 찾지 못했습니다.")); return
                ranked = rank(raw)
                candidates = ranked[:MAX_TRY_COUNTRY]
                opts = {"ipv6": native_ipv6(), "sysdns": self.opt["sysdns"].get()}
                good = []
                lock = threading.Lock()
                def test_one(c):
                    if gen != self.gen: return None
                    port = free_port()
                    e = self.new_engine(gen)
                    if not e: return None
                    try:
                        if not e.start(build_config(c, target[0], port, False, opts), port):
                            return None
                        r = probe(port)
                        return (c, r)
                    except Exception:
                        return None
                    finally:
                        e.stop()
                        with self.alock: self.pending.discard(e)
                with concurrent.futures.ThreadPoolExecutor(max_workers=PAR) as pool:
                    futures = [pool.submit(test_one, c) for c in candidates]
                    done_count = 0
                    for fut in concurrent.futures.as_completed(futures):
                        if gen != self.gen: return
                        done_count += 1
                        result = fut.result()
                        self.q.put(("status", f"{country} 서버 검사 중 ({done_count}/{len(candidates)})"))
                        if result:
                            good.append(result)
                            c, r = result
                            self.log(f"국가 검사 통과: {c['label']} → {r['ip']} {r['loc']} {r['ms']:.0f}ms")
                good.sort(key=lambda item: item[1]["ms"])
                lines = []
                for i, (c, r) in enumerate(good, 1):
                    lines.append(f"{i:02d}. {c['proto']} · {c['ip']}:{c['vpn'].get('server_port', '?')} · VPN 확인 {r['ms']:.0f} ms · 출구 {r['loc']}")
                if lines:
                    msg = f"{COUNTRY_NAMES.get(country, country)} 실제 VPN 연결 확인 결과: {len(lines)}개 사용 가능\n\n" + "\n".join(lines)
                else:
                    msg = f"{COUNTRY_NAMES.get(country, country)}: 검사한 {len(candidates)}개 후보 중 실제 VPN 연결 확인에 성공한 서버가 없습니다.\n\n서버가 일시적으로 응답하지 않거나 무료 서버 목록의 설정이 만료되었을 수 있습니다."
                msg += "\n\n표시된 서버만 실제 VPN 터널과 외부 IP 확인을 통과했습니다. 무료 서버는 상태가 바뀔 수 있습니다."
                self.q.put(("country_ping_result", msg))
            except Exception as e:
                self.q.put(("warn", f"국가 서버 검사 실패: {e}"))
            finally:
                self.q.put(("status", "대기 중" if self.state == "idle" else self.status.get()))
        threading.Thread(target=work, daemon=True).start()

    def on_killswitch_toggle(self):
        """킬스위치 설정을 저장하고, VPN이 내려간 상태에서만 브라우저 차단을 적용한다."""
        self.save()
        selected = self.sel()
        if not selected:
            return
        if self.opt["ks"].get() and self.state != "connected":
            ok = killswitch(True, selected[1])
            self.log("킬스위치: 브라우저 차단 규칙 " + ("적용 요청 성공" if ok else "적용 실패 — 관리자/방화벽 확인 필요"))
        elif not self.opt["ks"].get():
            ok = killswitch(False)
            self.log("킬스위치: 차단 규칙 해제 " + ("완료" if ok else "확인 필요"))

    def security_check(self):
        """킬스위치 규칙과 DNS 경유 설정을 점검한다. DNS 누수의 외부 실측을 보장하지 않는다."""
        self.log("보안 점검 시작: 방화벽 규칙 및 DNS 경유 설정 확인")
        self.status.set("킬스위치 / DNS 설정 점검 중...")
        connected = self.state == "connected"
        port = self.port
        ks_enabled = bool(self.opt["ks"].get())
        sysdns_enabled = bool(self.opt["sysdns"].get())
        def work():
            active = killswitch_active()
            lines = ["[킬스위치]"]
            if ks_enabled:
                if connected:
                    lines.append("VPN 연결 중: 브라우저 차단 규칙은 연결 완료 시 해제되는 것이 정상입니다.")
                    lines.append("현재 차단 규칙: " + ("존재함 (확인 필요: 연결 중에는 보통 불필요)" if active else "없음"))
                else:
                    lines.append("VPN 미연결 상태의 차단 규칙: " + ("규칙 존재 (활성 여부는 Windows 방화벽에서 추가 확인 권장)" if active else "규칙 없음 — 방화벽 규칙 생성 실패 가능성"))
            else:
                lines.append("킬스위치 옵션이 꺼져 있습니다. VPN 중단 시 브라우저 트래픽 차단을 보장하지 않습니다.")
            lines += ["", "[DNS 설정]"]
            if sysdns_enabled:
                lines.append("시스템 DNS 경유 옵션: 켜짐 (일반 포트 53 DNS 요청을 VPN 경유하도록 구성)")
                lines.append("주의: 앱 자체 DoH/DoT, VPN 밖에서 실행되는 앱 등 모든 DNS 경로의 누수 방지를 보장하지는 않습니다.")
            else:
                lines.append("시스템 DNS 경유 옵션: 꺼짐 (선택한 브라우저의 DNS만 처리하도록 구성)")
                lines.append("다른 프로그램의 DNS 요청은 VPN 밖으로 나갈 수 있습니다.")
            if connected:
                try:
                    r = probe(port)
                    lines += ["", "[VPN 경유 확인]", f"터널 외부 IP 확인: 성공 ({r['ip']} / 출구 {r['loc']}, {r['ms']:.0f} ms)"]
                    self.log(f"보안 점검: 터널 외부 IP 확인 성공 ({r['ip']} {r['loc']})")
                except Exception as ex:
                    lines += ["", "[VPN 경유 확인]", f"터널 외부 IP 확인 실패: {ex}"]
                    self.log(f"보안 점검: 터널 외부 IP 확인 실패: {ex}")
            else:
                lines += ["", "[VPN 경유 확인]", "연결 상태가 아니므로 터널 경유 외부 IP 확인은 생략했습니다."]
            lines += ["", "중요: 이 기능은 로컬 설정과 터널 연결을 점검합니다. 독립적인 외부 DNS 누수 실측 검사는 아닙니다."]
            self.q.put(("security_result", "\n".join(lines)))
            self.q.put(("status", "연결됨" if self.state == "connected" else "대기 중"))
        threading.Thread(target=work, daemon=True).start()

    def toggle_log(self, event=None):
        """기본 3줄 로그와 확장 로그를 전환한다."""
        self.log_expanded = not self.log_expanded
        self.log_w.configure(height=12 if self.log_expanded else 3)
        self.log_panel.configure(text=("로그 (최근 진행 과정 · 클릭하여 접기)" if self.log_expanded
                                       else "로그 (최근 진행 과정 · 클릭하여 펼치기)"))
        self.log_w.see("end")

    def copy_log(self): self.clipboard_clear(); self.clipboard_append(self.log_w.get("1.0", "end"))

    # --- UI 갱신 ---
    def log(self, m): self.q.put(("log", m))

    def pump(self):
        try:
            while True:
                k, v = self.q.get_nowait()
                if k == "log":
                    line = time.strftime("[%H:%M:%S] ") + v; file_log(v)
                    self.log_w.config(state="normal"); self.log_w.insert("end", line + "\n"); self.log_w.see("end"); self.log_w.config(state="disabled")
                elif k == "cmd": getattr(self, v)()
                elif k == "warn": self.after(50, lambda t=v: messagebox.showinfo(APP, t))
                elif k == "country_ping_result": self.after(50, lambda t=v: messagebox.showinfo("국가 서버 핑 확인", t))
                elif k == "security_result": self.after(50, lambda t=v: messagebox.showinfo("킬스위치 / DNS 설정 점검", t))
                elif k == "status":
                    self.status.set(v)
                    if self.tray: self.tray.title = f"{APP} - {v}"
                elif k == "det":
                    if v is None:
                        for x in self.det.values(): x.set("-")
                        self.cv.delete("all")
                    else:
                        for kk, vv in v.items(): self.det[kk].set(vv)
                elif k == "ping": self.show_ping()
                elif k == "state":
                    self.state = v; self.btn.config(text={"idle": "연결", "connecting": "취소", "connected": "연결 해제"}[v])
                    if v != "connected": self.t0 = None
                    if self.tray: self.tray.icon = make_icon(v)
        except queue.Empty: pass
        if self.t0: d = int(time.time() - self.t0); self.uptime.set(f"{d//3600:02d}:{d//60%60:02d}:{d%60:02d}")
        else: self.uptime.set("--:--:--")
        self.after(300, self.pump)

    def show_ping(self):
        """최근 응답 시간을 표시하고 성공/실패 표식을 포함한 간결한 그래프를 그린다."""
        v = list(self.pings)
        ok = [x for x in v if x is not None]
        recent = v[-12:]
        recent_ok = [x for x in recent if x is not None]
        if ok:
            cur = f"{v[-1]:.0f} ms" if v[-1] is not None else "실패"
            self.det["ping"].set(f"{cur} · 최근 평균 {sum(recent_ok)/len(recent_ok):.0f} ms" if recent_ok else cur)
        elif self.sent:
            self.det["ping"].set("최근 측정 실패")
        else:
            self.det["ping"].set("측정 중" if self.state == "connected" else "-")
        if self.sent:
            recent_sent = v[-20:]
            recent_lost = sum(x is None for x in recent_sent)
            recent_pct = recent_lost / max(1, len(recent_sent)) * 100
            total_pct = self.lost / max(1, self.sent) * 100
            self.det["loss"].set(f"최근 {recent_pct:.0f}% · 전체 {self.lost}/{self.sent} ({total_pct:.0f}%)")
        else:
            self.det["loss"].set("측정 중" if self.state == "connected" else "-")
        self.cv.delete("all")
        width = max(self.cv.winfo_width(), 300); height = max(self.cv.winfo_height(), 36)
        left, right, top, bottom = 4, width - 4, 5, height - 4
        for frac in (0.25, 0.5, 0.75):
            y = top + (bottom - top) * frac
            self.cv.create_line(left, y, right, y, fill="#3d4248" if self.opt["dark"].get() else "#e5e7eb", dash=(2, 3))
        if len(v) < 2:
            self.cv.create_text(left + 3, height // 2, anchor="w", text="연결 후 핑 기록이 여기에 표시됩니다", fill="#a0a0a0")
            return
        max_ping = max([x for x in v if x is not None] or [100])
        max_ping = max(100, max_ping * 1.15)
        step = (right - left) / max(1, len(v) - 1)
        points = []
        for i, value in enumerate(v):
            x = left + i * step
            if value is None:
                self.cv.create_line(x, top, x, bottom, fill="#ff5b5b", width=2)
                points = []
                continue
            y = bottom - (value / max_ping) * (bottom - top)
            if points:
                self.cv.create_line(points[-2], points[-1], x, y, fill="#45b36b", width=2)
            points = [x, y]
            self.cv.create_oval(x-1.5, y-1.5, x+1.5, y+1.5, fill="#45b36b", outline="")

    # --- 엔진 관리 ---
    def new_engine(self, gen):
        e = Engine(self.job, self.log)
        with self.alock:
            if gen != self.gen: return None
            self.pending.add(e)
        return e

    def stop_all(self, wait=False):
        with self.alock:
            engines = list(self.pending) + ([self.live] if self.live else []); self.pending.clear(); self.live = None
        def work():
            for e in engines: e.stop()
        if wait: work()
        else: self.stopper = threading.Thread(target=work, daemon=True); self.stopper.start()

    # --- 연결 제어 ---
    def toggle(self, auto=False):
        if self.state != "idle": return self.disconnect(preserve_killswitch=bool(self.opt["ks"].get()))
        sel = self.sel()
        if not sel: return None if auto else messagebox.showwarning("알림", "브라우저를 선택하세요")
        if self.mode.get() == "conf" and not self.conf.get(): return None if auto else messagebox.showwarning("알림", ".conf 파일을 선택하세요")
        self.save(); self.target = sel; self.tried.clear(); self.failover_count = 0
        self.snap = {"mode": self.mode.get(), "conf": self.conf.get(), "country": COUNTRY_CODE_BY_LABEL.get(self.country.get(), self.country.get()), "ks": self.opt["ks"].get(),
                     "sysdns": self.opt["sysdns"].get(), "pin": self.opt["pin"].get(),
                     "country_only": self.opt["country_only"].get()}
        if self.snap["ks"]:
            if killswitch(True, self.target[1]): self.log("킬스위치: 연결 시도 중 브라우저 차단 활성화")
            else: self.log("경고: 킬스위치 방화벽 규칙을 활성화하지 못했습니다. 관리자/방화벽 상태를 확인하세요.")
        self.start_connect()

    def start_connect(self):
        with self.alock: self.gen += 1; gen = self.gen
        self.q.put(("state", "connecting"))
        threading.Thread(target=self.connect, args=(gen,), daemon=True).start()

    def disconnect(self, status="대기 중", preserve_killswitch=False):
        with self.alock: self.gen += 1
        # VPN을 멈추기 전에 차단 규칙을 적용해 브라우저 트래픽 누수 가능성을 줄인다.
        if preserve_killswitch and self.snap.get("ks") and self.target:
            if not killswitch(True, self.target[1]): self.log("경고: 킬스위치 적용을 확인하지 못했습니다.")
            status += " · 킬스위치 유지"
        self.stop_all()
        if not preserve_killswitch:
            threading.Thread(target=killswitch, args=(False,), daemon=True).start()
        self.q.put(("state", "idle")); self.q.put(("status", status)); self.q.put(("det", None))

    def load_candidates(self) -> list:
        s = self.snap
        if s["mode"] == "conf": return [parse_conf(Path(s["conf"]).read_text(encoding="utf-8-sig"))]
        raw = fetch_all_feeds(s["country"], self.log, country_only=s.get("country_only", False))
        self.log(f"수집 완료: 중복 제거 후 총 {len(raw)}개 후보")
        cands = rank(raw); last = self.cfg.get("last", "")
        cands.sort(key=lambda c: c["key"] != last)                      # 마지막 성공 서버를 먼저
        if s["pin"] and any(c["key"] == last for c in cands): cands = [c for c in cands if c["key"] == last]
        limit = MAX_TRY_COUNTRY if s.get("country_only", False) else MAX_TRY
        selected = [c for c in cands if c["key"] not in self.tried][:limit]
        self.log(f"검증 대상으로 상위 {len(selected)}개 표시/사용 (전체 후보 {len(cands)}개, 제한 {limit}개)")
        if s.get("country_only", False): self.log(f"국가 전용 모드: {s["country"]} 피드만 사용하며, 느리거나 TCP 측정 실패한 후보도 최대 {limit}개까지 검증")
        return selected

    def connect(self, gen):
        S = lambda m: self.q.put(("status", m))
        try:
            if self.stopper: self.stopper.join(10)
            if not sing_path().exists():
                S("1/5 · sing-box 준비 중..."); self.log(f"sing-box {SINGBOX_VERSION} 다운로드")
                try: ensure_singbox(self.log)
                except Exception as e: raise RuntimeError(f"sing-box 다운로드 실패: {e} (수동 설치: github.com/SagerNet/sing-box/releases)")
            S("1/5 · 서버 목록 수집 중...")
            cands = self.load_candidates()
            if gen != self.gen: return
            if not cands:
                self.log("검사 결과: 시도할 후보 없음 (이미 실패한 후보 제외 또는 피드 비어 있음)")
                self.disconnect("실패: 사용 가능한 후보 없음", preserve_killswitch=bool(self.snap.get("ks")))
                return
            self.o = {"ipv6": native_ipv6(), "sysdns": self.snap["sysdns"]}
            self.log(f"2/5 · 후보 {len(cands)}개를 최대 {min(PAR, len(cands))}개씩 동시 검증; IPv6={'있음' if self.o['ipv6'] else '없음'}")
            S("2/5 · 후보 서버 연결 검증 중...")
            self.test_stats = {"tested": 0, "passed": 0, "failed": collections.Counter()}
            win = self.race(cands, gen, S)
            if gen != self.gen: return
            if win:
                S("3/5 · 검증된 서버의 TUN 터널 활성화 중...")
                if self.go_live(win[0], gen): return
                self.log("실패 원인: 검증 후 TUN 전환 단계에서 실패")
                self.tried.add(win[0]["key"])
                if gen == self.gen:
                    self.failover_count += 1
                    if self.failover_count <= MAX_AUTO_FAILOVERS:
                        self.log(f"TUN 전환 실패 후 다른 서버 시도 ({self.failover_count}/{MAX_AUTO_FAILOVERS})")
                        self.stop_all(); self.start_connect(); return
            if gen == self.gen:
                self.disconnect("실패: 연결 가능한 서버 없음", preserve_killswitch=bool(self.snap.get("ks")))
        except Exception as e:
            self.log(f"오류: {e}")
            if gen == self.gen: self.disconnect(f"오류: {e}", preserve_killswitch=bool(self.snap.get("ks")))

    def race(self, cands, gen, S):
        """후보를 병렬 검증하고 실제로 검사한 후보의 결과/실패 원인을 요약한다."""
        done, it, itl, win, n = threading.Event(), iter(range(len(cands))), threading.Lock(), [], [0]
        def worker():
            while not done.is_set() and gen == self.gen:
                with itl:
                    try: i = next(it)
                    except StopIteration: return
                    n[0] += 1; S(f"2/5 · 서버 검증 중 ({n[0]}/{len(cands)})")
                c = cands[i]; r = self.verify(c, gen, done)
                if r:
                    with itl:
                        if not win: win.append((c, r)); done.set()
                    return
                if gen == self.gen: self.tried.add(c["key"])
        ts = [threading.Thread(target=worker, daemon=True) for _ in range(min(PAR, len(cands)))]
        for t in ts: t.start()
        while any(t.is_alive() for t in ts) and not done.is_set() and gen == self.gen: time.sleep(0.1)
        done.set()
        for t in ts: t.join(2)
        stats = self.test_stats
        failed = sum(stats["failed"].values())
        reason_text = ", ".join(f"{k} {v}개" for k, v in stats["failed"].most_common()) or "실패 원인 없음"
        self.log(f"검사 요약: 실제 검사 {stats['tested']}개 · 통과 {stats['passed']}개 · 실패 {failed}개 ({reason_text})")
        return win[0] if win else None

    def verify(self, c, gen, done):
        port = free_port(); e = self.new_engine(gen)
        if not e: return None
        reason = None
        try:
            if not e.start(build_config(c, self.target[0], port, False, self.o), port):
                reason = "엔진 시작/서버 응답 실패"
                self.log(f"실패 [{reason}] {c['label']}")
                return None
            if done.is_set() or gen != self.gen: return None
            try:
                r = probe(port)
            except Exception as ex:
                reason = "외부 IP 확인 실패/시간 초과"
                self.log(f"실패 [{reason}] {c['label']}: {ex}")
                return None
            self.log(f"통과: {c['label']} → {r['ip']} {r['loc']} {r['ms']:.0f}ms")
            return r
        except Exception as ex:
            reason = "설정/연결 오류"
            self.log(f"실패 [{reason}] {c['label']}: {ex}")
            return None
        finally:
            if reason or (not done.is_set() and gen == self.gen):
                with self.stats_lock:
                    self.test_stats["tested"] += 1
                    if reason: self.test_stats["failed"][reason] += 1
                    else: self.test_stats["passed"] += 1
            e.stop()
            with self.alock: self.pending.discard(e)

    def go_live(self, c, gen) -> bool:
        port = free_port(); e = self.new_engine(gen)
        if not e: return False
        self.q.put(("status", f"3/5 · TUN 터널 활성화 중: {c['label']}"))
        if not e.start(build_config(c, self.target[0], port, True, self.o), port):
            e.stop(); self.log("TUN 엔진 시작 실패 (관리자 권한/드라이버 확인)"); return False
        with self.alock:
            self.pending.discard(e)
            if gen != self.gen: e.stop(); return False
            self.live = e
        self.q.put(("status", "4/5 · 터널을 통한 외부 IP 확인 중..."))
        try: r = probe(port)
        except Exception as ex: self.log(f"TUN 외부 IP 확인 실패: {ex}"); return False
        if gen != self.gen: return False
        self.port = port; self.pings.clear(); self.sent = self.lost = 0; self.t0 = time.time(); self.tried.add(c["key"])
        if self.snap["mode"] == "feed": self.cfg["last"] = c["key"]; save_settings(self.cfg)
        if self.snap.get("ks"):
            if killswitch(False): self.log("킬스위치: VPN 연결 확인 후 브라우저 차단 해제")
            else: self.log("경고: VPN 연결 후 킬스위치 규칙 해제 여부를 확인하지 못했습니다.")
        self.q.put(("state", "connected")); self.q.put(("status", "5/5 · 연결됨 (외부 IP 확인 완료)"))
        self.q.put(("det", {"server": c["label"], "relay": c["ip"], "exit": f"{r['ip']} ({r['loc']})",
                            "tcp": f"{c['tcp']:.0f} ms" if c.get("tcp") else "측정 불가 (UDP/WireGuard)"}))
        self.log(f"연결 완료: 출구 {r['ip']} {r['loc']}")
        if browser_running(self.target[0]):
            self.q.put(("warn", f"{self.target[0]}이(가) 이미 실행 중입니다.\n연결 전에 맺어진 기존 연결은 VPN을 타지 않으므로, "
                                "브라우저를 완전히 종료(트레이 포함) 후 다시 실행하세요."))
        threading.Thread(target=self.health, args=(gen, c, e), daemon=True).start()
        return True

    def health(self, gen, c, e):
        fails = tick = 0
        while gen == self.gen:
            time.sleep(1); tick += 1
            if gen != self.gen: return
            if not e.alive(): return self.failover(gen, "엔진 종료됨")      # 1초 내 감지
            if tick % PING_SEC: continue
            self.sent += 1
            try:
                self.pings.append(ping(self.port)); fails = 0
                if tick % (PING_SEC * 6) == 0:
                    r = probe(self.port); self.q.put(("det", {"exit": f"{r['ip']} ({r['loc']})"}))
                self.q.put(("status", "연결됨 (정상)"))
            except Exception as ex:
                fails += 1; self.lost += 1; self.pings.append(None)
                self.log(f"핑 실패 {fails}/{FAIL_LIMIT}: {ex}"); self.q.put(("status", f"불안정 ({fails}/{FAIL_LIMIT})"))
                if fails >= FAIL_LIMIT: return self.failover(gen, "핑 연속 실패")
            self.q.put(("ping", None))

    def failover(self, gen, why):
        with self.alock:
            if gen != self.gen: return
        self.failover_count += 1
        if self.snap.get("ks") and self.target:
            if killswitch(True, self.target[1]): self.log("킬스위치: 서버 전환 중 브라우저 차단 활성화")
            else: self.log("경고: 서버 전환 중 킬스위치 규칙 활성화 실패")
        self.log(f"{why} → 다른 서버로 전환 시도 ({self.failover_count}/{MAX_AUTO_FAILOVERS})")
        self.q.put(("det", None)); self.q.put(("status", "서버 전환 중..."))
        self.stop_all()
        if self.failover_count > MAX_AUTO_FAILOVERS:
            self.disconnect("자동 전환 한도 도달", preserve_killswitch=bool(self.snap.get("ks")))
            self.log("자동 서버 전환을 중지했습니다. 다시 연결하려면 연결 버튼을 누르세요.")
            return
        self.start_connect()

    # --- 트레이 ---
    def hide_to_tray(self):
        self.save(); self.withdraw()
        if self.tray is None:
            C = lambda name: (lambda *_: self.q.put(("cmd", name)))
            menu = pystray.Menu(
                pystray.MenuItem("열기", C("show"), default=True),
                pystray.MenuItem(lambda _: "연결 해제" if self.state != "idle" else "연결", C("toggle")),
                pystray.MenuItem("종료", C("quit_app")))
            self.tray = pystray.Icon(APP, make_icon(self.state), f"{APP} - {self.status.get()}", menu)
            self.tray.run_detached()
            try: self.tray.notify("트레이에서 계속 실행 중입니다. 종료는 트레이 아이콘 우클릭 → 종료", APP)
            except Exception: pass

    def show(self): self.deiconify(); self.lift(); self.focus_force()

    def quit_app(self):
        self.save()
        with self.alock: self.gen += 1
        self.stop_all(wait=True)
        selected = self.sel()
        if self.opt["ks"].get() and selected:
            # 앱 종료 후에도 VPN이 없는 동안 브라우저가 직접 인터넷으로 나가지 않도록 유지
            killswitch(True, selected[1])
        else:
            killswitch(False)
        if self.tray: self.tray.stop()
        self.destroy()

if __name__ == "__main__":
    if sys.platform != "win32": sys.exit("Windows 전용")
    if not is_admin():  # exe는 --uac-admin으로 항상 관리자; 개발(py) 실행 시에만 재실행
        args = " ".join(f'"{a}"' for a in (sys.argv[1:] if FROZEN else sys.argv))
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, args, None, 1); sys.exit()
    if not single_instance():
        ctypes.windll.user32.MessageBoxW(None, f"{APP}이(가) 이미 실행 중입니다 (트레이 확인).", APP, 0x40); sys.exit()
    App().mainloop()
