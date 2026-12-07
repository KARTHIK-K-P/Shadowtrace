"""
ShadowTrace desktop helper - Windows / macOS / Linux (X11)

Normally started in the background by the ShadowTrace server in --local mode.
Hover over an IP / domain / URL / hash in any app, press Ctrl+Alt+X (Ctrl+Shift+X on macOS),
and a popup shows reputation, score, domain, country, and ISP. It closes when you move away,
press Esc, or click ×. It only works while you have pressed Start in the ShadowTrace web app.

Works out of the box even if python3-tk (tkinter) is not installed on Linux by falling back
to native GTK 3 (PyGObject) or zenity/notify-send, and falls back to native X11 / GDK /
Tesseract CLI when optional pip packages are missing.

Manual / remote use (helper on a different PC than the server):
    python3 shadowtrace_agent.py --server https://your-shadowtrace-host --token TOKEN
Options: --server URL  --token TOKEN  --hotkey "<ctrl>+<alt>+x"  --reset  --local
"""
import argparse
import ctypes
import io
import json
import math
import os
import platform
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

try:
    import tkinter as tk
    from tkinter import font as tkfont
except Exception:
    tk = None
    tkfont = None

Gtk = None
Gdk = None
GLib = None
if sys.platform.startswith("linux"):
    try:
        import gi
        gi.require_version("Gtk", "3.0")
        from gi.repository import Gtk as _Gtk, Gdk as _Gdk, GLib as _GLib
        Gtk, Gdk, GLib = _Gtk, _Gdk, _GLib
    except Exception:
        Gtk = Gdk = GLib = None

import requests

try:
    from PIL import Image, ImageGrab, ImageOps, ImageStat
except ImportError as e:
    sys.exit(
        f"Could not load Pillow: {e}\n"
        f"Run: pip install -r agent-requirements.txt"
    )

try:
    import mss
except Exception:
    mss = None

try:
    import pytesseract
except Exception:
    pytesseract = None

try:
    from pynput import keyboard as pynput_keyboard
except Exception:
    pynput_keyboard = None

# ---------------- platform ----------------
SYSTEM = platform.system()
IS_WIN, IS_MAC, IS_LINUX = SYSTEM == "Windows", SYSTEM == "Darwin", SYSTEM == "Linux"

# ---------------- settings ----------------
DEFAULT_HOTKEY = "<ctrl>+<shift>+x" if IS_MAC else "<ctrl>+<alt>+x"
DEFAULT_BOX_HOTKEY = "<ctrl>+<shift>+b" if IS_MAC else "<ctrl>+<alt>+b"
CAPTURE_W, CAPTURE_H = 600, 110
UPSCALE = 3
MAX_DIST = 75
DISMISS_RADIUS = 24
AUTO_HOVER_DWELL_SEC = 0.30
CACHE_TTL_SEC = 600
LOCAL_GIVE_UP_AFTER = 20
CONFIG_PATH = Path.home() / ".shadowtrace_agent.json"

UI_FONT = "Segoe UI" if IS_WIN else ("Helvetica Neue" if IS_MAC else "DejaVu Sans")
MONO_FONT = "Consolas" if IS_WIN else ("Menlo" if IS_MAC else "DejaVu Sans Mono")

if IS_WIN:
    try:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def select_best_fonts(root=None):
    """Pick the cleanest installed UI and monospace fonts on the current OS."""
    global UI_FONT, MONO_FONT
    if not tkfont or root is None:
        return
    try:
        available = {f.lower(): f for f in tkfont.families(root)}
        ui_prefs = ("Segoe UI", "SF Pro Text", "Helvetica Neue", "Inter", "Ubuntu", "Cantarell", "Noto Sans", "DejaVu Sans", "Arial")
        mono_prefs = ("JetBrains Mono", "Cascadia Mono", "Consolas", "SF Mono", "Menlo", "Ubuntu Mono", "DejaVu Sans Mono", "Courier New")
        for name in ui_prefs:
            if name.lower() in available:
                UI_FONT = available[name.lower()]
                break
        for name in mono_prefs:
            if name.lower() in available:
                MONO_FONT = available[name.lower()]
                break
    except Exception:
        pass


# ---------------- target detection ----------------
HASH_RE = re.compile(r'^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$')
IPV4_RE = re.compile(r'^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$')
DOMAIN_RE = re.compile(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')

EXCLUDED_DOMAIN_SUFFIXES = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "tsv", "log", "json",
    "xml", "yaml", "yml", "md", "rtf", "png", "jpg", "jpeg", "gif", "svg", "bmp", "webp",
    "ico", "exe", "dll", "bat", "cmd", "sh", "ps1", "py", "js", "ts", "jsx", "tsx", "css",
    "html", "htm", "php", "asp", "aspx", "jsp", "java", "class", "jar", "rar", "gz", "tar",
    "tgz", "7z", "iso", "img", "bin", "dat", "tmp", "bak", "cfg", "conf", "ini", "sys",
    "lnk", "msi", "apk", "dmg", "pem", "crt", "cer", "pfx", "sql", "db",
}

_OCT = r'(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'
BOX_IP_RE = re.compile(rf'(?<![\d.]){_OCT}(?:\.{_OCT}){{3}}(?!\d|\.\d)')
BOX_HASH_RE = re.compile(r'(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Fa-f0-9])')
BOX_URL_RE = re.compile(r'https?://[^\s<>"\'`{}|\\^]+', re.I)
BOX_DOMAIN_RE = re.compile(r'(?<![A-Za-z0-9_-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9_-])')


def refang(s):
    s = re.sub(r'hxxp', 'http', s, flags=re.I)
    s = re.sub(r'\[\s*://\s*\]', '://', s)
    s = re.sub(r'\[\s*:\s*\]', ':', s)
    s = re.sub(r'\[\s*@\s*\]', '@', s)
    return re.sub(r'\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[\s*dot\s*\]|\(\s*dot\s*\)', '.', s, flags=re.I)


def clean_token(t):
    t = refang(t.strip())
    t = t.strip('"\'<>()[]{},;:|')
    return t.rstrip('.,;:')


def detect(t):
    if IPV4_RE.match(t):
        return 'ip'
    if HASH_RE.match(t):
        return 'hash'
    if t.lower().startswith(('http://', 'https://')):
        return 'url'
    bare = t.split('/', 1)[0].split('?', 1)[0]
    if ('/' in t or '?' in t) and DOMAIN_RE.match(bare):
        return 'url'
    if DOMAIN_RE.match(t):
        return 'domain'
    return None


def extract_box_indicators(raw_text):
    text = refang(raw_text or "")
    out = []
    seen = set()

    def push(val, kind):
        k = f"{kind}:{val if kind == 'url' else val.lower()}"
        if k in seen:
            return
        seen.add(k)
        out.append({"indicator": val, "type": kind})

    for m in BOX_URL_RE.finditer(text):
        u = m.group(0).rstrip('.,;:!?)]}\'"')
        if len(u) > 8:
            push(u, "url")
    rest = BOX_URL_RE.sub(" ", text)

    for m in BOX_IP_RE.finditer(rest):
        push(m.group(0), "ip")
    for m in BOX_HASH_RE.finditer(rest):
        push(m.group(0).lower(), "hash")
    for m in BOX_DOMAIN_RE.finditer(rest):
        d = m.group(0).lower()
        tld = d.rsplit(".", 1)[-1]
        if tld in EXCLUDED_DOMAIN_SUFFIXES:
            continue
        push(d, "domain")
    return out[:300]


# ---------------- startup checks ----------------
def find_tesseract():
    exe = shutil.which("tesseract")
    if exe:
        return exe
    cands = []
    if IS_WIN:
        for var in ("ProgramFiles", "ProgramFiles(x86)"):
            if os.environ.get(var):
                cands.append(Path(os.environ[var]) / "Tesseract-OCR" / "tesseract.exe")
        if os.environ.get("LOCALAPPDATA"):
            cands.append(Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Tesseract-OCR" / "tesseract.exe")
    elif IS_MAC:
        cands += [Path(p) for p in ("/opt/homebrew/bin/tesseract", "/usr/local/bin/tesseract", "/opt/local/bin/tesseract")]
    else:
        cands += [Path(p) for p in ("/usr/bin/tesseract", "/usr/local/bin/tesseract", "/snap/bin/tesseract")]
    for c in cands:
        if c.exists():
            return str(c)
    return None


TESS_HELP = {
    "Windows": "Install Tesseract OCR from https://github.com/UB-Mannheim/tesseract/wiki, then restart the app.",
    "Darwin": "Run: brew install tesseract  then restart the app.",
    "Linux": "Run: sudo apt install tesseract-ocr  (Fedora: sudo dnf install tesseract)  then restart the app.",
}

TESSERACT_CMD = None


def preflight():
    global TESSERACT_CMD
    exe = find_tesseract()
    if not exe:
        sys.exit("[helper] Tesseract OCR was not found, so hover lookup is disabled.\n[helper] "
                 + TESS_HELP.get(SYSTEM, "Install Tesseract OCR and add it to PATH."))
    TESSERACT_CMD = exe
    if pytesseract is not None:
        pytesseract.pytesseract.tesseract_cmd = exe

    if IS_LINUX:
        wayland = os.environ.get("XDG_SESSION_TYPE", "").lower() == "wayland"
        if wayland or (os.environ.get("WAYLAND_DISPLAY") and not os.environ.get("DISPLAY")):
            print("[helper] WARNING: Wayland session detected. Global hotkeys and screen capture\n"
                  "         may be restricted on Wayland. Choose an X11/Xorg session if needed.\n")
    if IS_MAC:
        print("[helper] macOS: allow Terminal / Python under System Settings > Privacy & Security >\n"
              "         Accessibility, Input Monitoring, and Screen Recording.\n")


# ---------------- config ----------------
def load_config(args):
    if args.local:
        server = os.environ.get("SHADOWTRACE_SERVER", "")
        secret = os.environ.get("SHADOWTRACE_LOCAL_SECRET", "")
        if not server or not secret:
            sys.exit("[helper] --local needs SHADOWTRACE_SERVER and SHADOWTRACE_LOCAL_SECRET.")
        return {
            "server": server.rstrip("/"),
            "secret": secret,
            "hotkey": args.hotkey or os.environ.get("SHADOWTRACE_HOTKEY") or DEFAULT_HOTKEY,
        }

    cfg = {}
    if CONFIG_PATH.exists() and not args.reset:
        try:
            cfg = json.loads(CONFIG_PATH.read_text())
        except Exception:
            cfg = {}
    cfg["server"] = args.server or os.environ.get("SHADOWTRACE_SERVER") or cfg.get("server", "")
    cfg["token"] = args.token or os.environ.get("SHADOWTRACE_TOKEN") or cfg.get("token", "")
    cfg["hotkey"] = args.hotkey or cfg.get("hotkey") or DEFAULT_HOTKEY

    if not cfg["server"] or not cfg["token"]:
        if not sys.stdin or not sys.stdin.isatty():
            sys.exit("Missing server/token. Run once in a terminal, or pass --server and --token.")
        print("First-time setup")
        if not cfg["server"]:
            cfg["server"] = input("ShadowTrace server URL (e.g. https://your-shadowtrace-host): ").strip()
        if not cfg["token"]:
            cfg["token"] = input("Helper token (web app -> 'Helper token'): ").strip()

    cfg["server"] = cfg["server"].rstrip("/")
    if not cfg["server"].startswith(("http://", "https://")):
        cfg["server"] = "https://" + cfg["server"]

    try:
        CONFIG_PATH.write_text(json.dumps(cfg))
        if not IS_WIN:
            CONFIG_PATH.chmod(0o600)
    except Exception as e:
        print(f"(could not save config: {e})")
    return cfg


# ---------------- server calls ----------------
class Api:
    def __init__(self, cfg):
        self.base = cfg["server"]
        self.local = bool(cfg.get("secret"))
        auth = {"X-Local-Secret": cfg["secret"]} if self.local else {"Authorization": f"Bearer {cfg['token']}"}
        self.h = {**auth, "Content-Type": "application/json"}
        self.session = requests.Session()
        self.cache = {}

    def state(self, conflicts=None):
        params = {}
        if conflicts:
            if conflicts.get("hover"):
                params["conflict_hover"] = conflicts["hover"]
            if conflicts.get("box"):
                params["conflict_box"] = conflicts["box"]
        r = self.session.get(f"{self.base}/api/agent/state", headers=self.h, params=params, timeout=6)
        if r.status_code == 401:
            raise PermissionError(
                "Helper was rejected by the server. "
                + ("Restart the server." if self.local else "Run again with --reset and a new token.")
            )
        r.raise_for_status()
        data = r.json()
        mode = data.get("check_mode") or data.get("hover_mode") or "auto"
        return {
            "active": bool(data.get("active")),
            "web_focused": bool(data.get("web_focused")),
            "check_mode": mode,
            "hover_mode": mode,
            "hover_hotkey": data.get("hover_hotkey") or DEFAULT_HOTKEY,
            "box_hotkey": data.get("box_hotkey") or DEFAULT_BOX_HOTKEY,
            "hover_hotkey_label": data.get("hover_hotkey_label") or "Ctrl+Alt+X",
            "box_hotkey_label": data.get("box_hotkey_label") or "Ctrl+Alt+B",
        }

    def get_cached(self, target):
        key = str(target or "").strip().lower()
        entry = self.cache.get(key)
        if entry and (time.monotonic() - entry[0]) < CACHE_TTL_SEC:
            return entry[1]
        return None

    def lookup(self, target):
        cached = self.get_cached(target)
        if cached is not None:
            return cached
        r = self.session.post(f"{self.base}/api/agent/lookup", headers=self.h, json={"target": target}, timeout=20)
        try:
            data = r.json()
        except Exception:
            data = {}
        if r.status_code != 200:
            raise RuntimeError(data.get("error", f"Server error {r.status_code}"))
        self.cache[str(target or "").strip().lower()] = (time.monotonic(), data)
        return data

    def box_lookup(self, items, on_event):
        # Send ONLY extracted indicator strings, never any screenshot.
        with requests.post(
            f"{self.base}/api/agent/box-lookup",
            headers=self.h,
            json={"items": items},
            stream=True,
            timeout=120,
        ) as r:
            if r.status_code != 200:
                try:
                    err = r.json().get("error")
                except Exception:
                    err = None
                raise RuntimeError(err or f"Server error {r.status_code}")
            for line in r.iter_lines(decode_unicode=True):
                if not line:
                    continue
                try:
                    on_event(json.loads(line))
                except Exception:
                    continue


# ---------------- screen capture + OCR ----------------
def grab_around(x, y):
    """Capture a strip around cursor (mss -> Gdk X11 root -> ImageGrab)."""
    if mss is not None:
        with mss.mss() as sct:
            vs = sct.monitors[0]
            w = min(CAPTURE_W, vs["width"])
            h = min(CAPTURE_H, vs["height"])
            left = max(vs["left"], min(x - w // 2, vs["left"] + vs["width"] - w))
            top = max(vs["top"], min(y - h // 2, vs["top"] + vs["height"] - h))
            shot = sct.grab({"left": left, "top": top, "width": w, "height": h})
            img = Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")
        scale = img.width / w
        return img, ((x - left) * scale, (y - top) * scale), scale

    if Gdk is not None:
        root_win = Gdk.get_default_root_window()
        if root_win is not None:
            sw = root_win.get_width()
            sh = root_win.get_height()
            w = min(CAPTURE_W, sw)
            h = min(CAPTURE_H, sh)
            left = max(0, min(x - w // 2, sw - w))
            top = max(0, min(y - h // 2, sh - h))
            pb = Gdk.pixbuf_get_from_window(root_win, left, top, w, h)
            if pb is not None:
                mode = "RGBA" if pb.get_has_alpha() else "RGB"
                img = Image.frombytes(
                    mode,
                    (pb.get_width(), pb.get_height()),
                    pb.get_pixels(),
                    "raw",
                    mode,
                    pb.get_rowstride(),
                ).convert("RGB")
                scale = img.width / w
                return img, ((x - left) * scale, (y - top) * scale), scale

    # Fallback via ImageGrab
    bbox_img = ImageGrab.grab()
    sw, sh = bbox_img.size
    w = min(CAPTURE_W, sw)
    h = min(CAPTURE_H, sh)
    left = max(0, min(x - w // 2, sw - w))
    top = max(0, min(y - h // 2, sh - h))
    crop = bbox_img.crop((left, top, left + w, top + h)).convert("RGB")
    return crop, (float(x - left), float(y - top)), 1.0


def _tsv_rows_via_cli(gray, psm):
    buf = io.BytesIO()
    gray.save(buf, format="PNG")
    proc = subprocess.run(
        [TESSERACT_CMD, "-", "stdout", "--psm", str(psm), "tsv"],
        input=buf.getvalue(),
        capture_output=True,
        timeout=10,
    )
    rows = {"text": [], "left": [], "top": [], "width": [], "height": []}
    lines = proc.stdout.decode("utf-8", errors="replace").splitlines()
    for line in lines[1:]:
        parts = line.split("\t")
        if len(parts) < 12:
            continue
        try:
            rows["left"].append(int(parts[6]))
            rows["top"].append(int(parts[7]))
            rows["width"].append(int(parts[8]))
            rows["height"].append(int(parts[9]))
            rows["text"].append(parts[11])
        except ValueError:
            continue
    return rows


def _ocr_nearest(gray, cx, cy, max_dist, psm):
    if pytesseract is not None:
        data = pytesseract.image_to_data(gray, config=f"--psm {psm}", output_type=pytesseract.Output.DICT)
    else:
        data = _tsv_rows_via_cli(gray, psm)
    best = None
    for i, raw in enumerate(data["text"]):
        t = clean_token(raw or "")
        if not t or not detect(t):
            continue
        l, tp, w, h = data["left"][i], data["top"][i], data["width"][i], data["height"][i]
        dx = 0 if l <= cx <= l + w else min(abs(cx - l), abs(cx - (l + w)))
        dy = 0 if tp <= cy <= tp + h else min(abs(cy - tp), abs(cy - (tp + h)))
        dist = math.hypot(dx, dy)
        if best is None or dist < best[0]:
            best = (dist, t)
    return best[1] if best and best[0] <= max_dist else None


def grab_fullscreen():
    """Capture full virtual desktop (mss -> Gdk X11 root -> ImageGrab) for local OCR only."""
    if mss is not None:
        with mss.mss() as sct:
            vs = sct.monitors[0]
            shot = sct.grab(vs)
            img = Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")
        scale = img.width / max(1, vs["width"])
        return img, vs["left"], vs["top"], vs["width"], vs["height"], scale

    if Gdk is not None:
        root_win = Gdk.get_default_root_window()
        if root_win is not None:
            sw = root_win.get_width()
            sh = root_win.get_height()
            pb = Gdk.pixbuf_get_from_window(root_win, 0, 0, sw, sh)
            if pb is not None:
                mode = "RGBA" if pb.get_has_alpha() else "RGB"
                img = Image.frombytes(
                    mode,
                    (pb.get_width(), pb.get_height()),
                    pb.get_pixels(),
                    "raw",
                    mode,
                    pb.get_rowstride(),
                ).convert("RGB")
                scale = img.width / max(1, sw)
                return img, 0, 0, sw, sh, scale

    img = ImageGrab.grab().convert("RGB")
    return img, 0, 0, img.width, img.height, 1.0


def ocr_full_text(img):
    """Run local Tesseract OCR over a cropped image region."""
    gray = ImageOps.autocontrast(ImageOps.grayscale(img))
    f = 2.0 if gray.width < 1200 else 1.5
    gray = gray.resize((max(1, int(gray.width * f)), max(1, int(gray.height * f))), Image.LANCZOS)
    if ImageStat.Stat(gray).mean[0] < 110:
        gray = ImageOps.invert(gray)
    if pytesseract is not None:
        return pytesseract.image_to_string(gray, config="--psm 6") or ""
    buf = io.BytesIO()
    gray.save(buf, format="PNG")
    proc = subprocess.run(
        [TESSERACT_CMD, "-", "stdout", "--psm", "6"],
        input=buf.getvalue(),
        capture_output=True,
        timeout=15,
    )
    return proc.stdout.decode("utf-8", errors="replace")


def read_target_at(img, cursor_px, scale):
    gray = ImageOps.autocontrast(ImageOps.grayscale(img))
    f = max(1.0, UPSCALE / scale)
    gray = gray.resize((int(gray.width * f), int(gray.height * f)), Image.LANCZOS)
    if ImageStat.Stat(gray).mean[0] < 110:
        gray = ImageOps.invert(gray)
    cx, cy = cursor_px[0] * f, cursor_px[1] * f
    max_dist = MAX_DIST * scale * f
    return _ocr_nearest(gray, cx, cy, max_dist, 11) or _ocr_nearest(gray, cx, cy, max_dist, 6)


# ---------------- shared presentation ----------------
COLORS = {
    "Clean": ("#10b981", "#064e3b"),
    "Suspicious": ("#fbbf24", "#451a03"),
    "Malicious": ("#ef4444", "#7f1d1d"),
    "Queued": ("#60a5fa", "#1e3a5f"),
    "No API Keys": ("#eab308", "#3f2d0a"),
    "Unknown": ("#d1d5db", "#262626"),
    "Error": ("#f87171", "#451a1a"),
}
ICONS = {"ip": "🌐", "domain": "🔗", "url": "🌍", "hash": "🧬"}


def flag(code):
    if not code or len(code) != 2 or not code.isalpha():
        return "🌐"
    return "".join(chr(127397 + ord(c)) for c in code.upper())


def verdict(d):
    v = str(d.get("verdict") or "").lower()
    if v in ("malicious", "suspicious", "clean", "unknown"):
        return v.capitalize()
    rep = d.get("reputation")
    if rep in ("Queued", "No API Keys"):
        return rep
    sc = d.get("abuse_score", -1)
    if sc < 0:
        return "Unknown"
    if sc >= 50:
        return "Malicious"
    if sc >= 1:
        return "Suspicious"
    return "Clean"


def safe_csv_cell(val):
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        s = "'" + s
    return '"' + s.replace('"', '""') + '"'


def write_box_csv(rows, out_path=None):
    if out_path is None:
        dl_dir = Path.home() / "Downloads"
        target_dir = dl_dir if dl_dir.exists() else Path.home()
        ts = time.strftime("%Y%m%d_%H%M%S")
        out_path = target_dir / f"shadowtrace_box_{ts}.csv"
    lines = ["indicator,type,verdict,country,domain,source,score"]
    for r in rows:
        sc = r.get("abuse_score", -1)
        cn = r.get("country_name") or "Unknown"
        dom = r.get("domain") or "Unknown"
        lines.append(",".join([
            safe_csv_cell(r.get("indicator") or r.get("ip") or ""),
            safe_csv_cell(r.get("type") or ""),
            safe_csv_cell(verdict(r).lower()),
            safe_csv_cell(cn if cn not in ("", "—") else "Unknown"),
            safe_csv_cell(dom if dom not in ("", "—", "N/A") else "Unknown"),
            safe_csv_cell(r.get("source") or "None"),
            safe_csv_cell(sc if sc >= 0 else ""),
        ]))
    Path(out_path).write_text("\r\n".join(lines), encoding="utf-8")
    return str(out_path)


# ---------------- Tkinter Popup ----------------
class TkPopup:
    BG = "#0e0b09"
    CARD = "#17120e"
    BORDER = "#ff6a1a"
    TRACK = "#241d18"

    def __init__(self, root):
        self.root = root
        self.win = None
        self.origin = (0, 0)
        self.away_since = None
        self.current_target = None

    def pointerxy(self):
        return self.root.winfo_pointerxy()

    def is_open(self):
        return self.win is not None

    def close(self):
        self.away_since = None
        self.current_target = None
        if self.win is not None:
            try:
                self.win.destroy()
            except Exception:
                pass
            self.win = None

    def is_cursor_inside(self):
        if self.win is None:
            return False
        px, py = self.root.winfo_pointerxy()
        m = 10
        x1, y1 = self.win.winfo_rootx() - m, self.win.winfo_rooty() - m
        x2, y2 = x1 + self.win.winfo_width() + 2 * m, y1 + self.win.winfo_height() + 2 * m
        return x1 <= px <= x2 and y1 <= py <= y2

    def _build(self, x, y, title_tag="LOOKUP"):
        self.close()
        self.origin = (x, y)
        w = tk.Toplevel(self.root)
        w.overrideredirect(True)
        try:
            w.attributes("-topmost", True)
        except Exception:
            pass
        if IS_MAC:
            try:
                w.tk.call("::tk::unsupported::MacWindowStyle", "style", w._w, "help", "noActivates")
            except Exception:
                pass
        w.bind("<Escape>", lambda _e: self.close())
        w.configure(bg=self.BORDER)
        outer = tk.Frame(w, bg=self.BG, padx=16, pady=13)
        outer.pack(padx=1.5, pady=1.5, fill="both", expand=True)

        head = tk.Frame(outer, bg=self.BG)
        head.pack(fill="x", pady=(0, 8))
        tk.Label(head, text="SHADOWTRACE", fg="#ff8a4c", bg=self.BG, font=(UI_FONT, 9, "bold")).pack(side="left")
        tk.Label(head, text=f" · {title_tag}", fg="#8a8a8a", bg=self.BG, font=(UI_FONT, 9, "bold")).pack(side="left")
        close_btn = tk.Label(head, text=" ✕ ", fg="#9ca3af", bg=self.BG, cursor="hand2", font=(UI_FONT, 10, "bold"))
        close_btn.pack(side="right")
        close_btn.bind("<Button-1>", lambda _e: self.close())

        self.win = w
        return outer

    def _place(self):
        self.win.update_idletasks()
        x, y = self.origin
        W = max(350, self.win.winfo_reqwidth())
        H = self.win.winfo_reqheight()
        sw, sh = self.win.winfo_screenwidth(), self.win.winfo_screenheight()
        px = x + 18 if x + 18 + W < sw else x - W - 18
        py = y + 18 if y + 18 + H < sh else y - H - 18
        self.win.geometry(f"{W}x{H}+{max(px, 8)}+{max(py, 8)}")
        self.win.lift()

    def loading(self, x, y, text="Checking…"):
        inner = self._build(x, y, "SCANNING")
        tk.Label(inner, text=text, fg="#ffb380", bg=self.BG, anchor="w", justify="left", wraplength=330, font=(UI_FONT, 11, "bold")).pack(anchor="w", pady=(2, 2))
        self._place()

    def message(self, x, y, text, color="#f87171"):
        inner = self._build(x, y, "NOTICE")
        tk.Label(inner, text=text, fg=color, bg=self.BG, anchor="w", justify="left", wraplength=330, font=(UI_FONT, 10, "bold")).pack(anchor="w", pady=(2, 4))
        tk.Label(inner, text="Move cursor away or press Esc to close", fg="#6b7280", bg=self.BG, font=(UI_FONT, 8)).pack(anchor="w")
        self._place()

    def _row(self, parent, label, value, val_color="#f5f5f0"):
        row = tk.Frame(parent, bg=self.CARD)
        row.pack(fill="x", pady=3)
        tk.Label(row, text=label, fg="#9ca3af", bg=self.CARD, width=10, anchor="w", font=(UI_FONT, 9, "bold")).pack(side="left")
        tk.Label(row, text=value, fg=val_color, bg=self.CARD, anchor="w", justify="left", wraplength=240, font=(UI_FONT, 10)).pack(side="left", fill="x", expand=True)

    def result(self, d):
        x, y = self.origin
        ttype = (d.get("type") or "target").upper()
        inner = self._build(x, y, ttype)
        target_str = str(d.get("target") or "Unknown")

        tbox = tk.Frame(inner, bg=self.CARD, padx=10, pady=8)
        tbox.pack(fill="x", pady=(0, 10))
        tk.Label(tbox, text=f"{ICONS.get(d.get('type'), '🎯')} {target_str[:80]}", fg="#f5f5f0", bg=self.CARD, anchor="w", justify="left", wraplength=270, font=(MONO_FONT, 11, "bold")).pack(side="left", fill="x", expand=True)
        copy_lbl = tk.Label(tbox, text="Copy", fg="#ffb380", bg="#261d17", padx=8, pady=2, cursor="hand2", font=(UI_FONT, 8, "bold"))
        copy_lbl.pack(side="right", padx=(8, 0))

        def do_copy(_e=None):
            try:
                self.root.clipboard_clear()
                self.root.clipboard_append(target_str)
                copy_lbl.config(text="Copied!", fg="#10b981")
            except Exception:
                pass
        copy_lbl.bind("<Button-1>", do_copy)

        v = verdict(d)
        fg_col, bg_col = COLORS.get(v, ("#f5f5f0", "#262626"))
        sc = d.get("abuse_score", -1)

        rep_row = tk.Frame(inner, bg=self.BG)
        rep_row.pack(fill="x", pady=(0, 8))
        tk.Label(rep_row, text=f"  {v.upper()}  ", fg=fg_col, bg=bg_col, padx=6, pady=3, font=(UI_FONT, 10, "bold")).pack(side="left")
        score_txt = f"Score: {sc} / 100" if sc >= 0 else "Score: N/A"
        tk.Label(rep_row, text=score_txt, fg=fg_col, bg=self.BG, font=(MONO_FONT, 10, "bold")).pack(side="right")

        bar_w = 326
        track = tk.Frame(inner, bg=self.TRACK, width=bar_w, height=6)
        track.pack(fill="x", pady=(0, 10))
        track.pack_propagate(False)
        pct = max(0, min(100, sc)) if sc >= 0 else 0
        if pct > 0:
            fill = tk.Frame(track, bg=fg_col, width=max(6, int(bar_w * pct / 100)), height=6)
            fill.pack(side="left", fill="y")

        details = tk.Frame(inner, bg=self.CARD, padx=10, pady=8)
        details.pack(fill="x", pady=(0, 8))

        detail = d.get("detail") or "Unknown"
        domain_val = detail[:65] if detail not in ("Unknown", "N/A", "") else "—"
        country_name = d.get("country_name") or "Unknown"
        country_val = f"{flag(d.get('country_code'))} {country_name}"

        self._row(details, "Reputation", v, fg_col)
        self._row(details, "Domain", domain_val, "#ff9e68" if domain_val != "—" else "#8a8a8a")
        self._row(details, "Country", country_val, "#f5f5f0" if country_name != "Unknown" else "#8a8a8a")
        isp = d.get("isp")
        if isp not in (None, "", "N/A", "Unknown"):
            self._row(details, "ISP / Org", str(isp)[:55], "#d4d4d4")
        reports = d.get("total_reports")
        if reports:
            self._row(details, "Reports", str(reports), "#d4d4d4")

        tk.Label(inner, text="Move cursor away, press Esc, or click ✕ to close", fg="#6b7280", bg=self.BG, font=(UI_FONT, 8)).pack(anchor="w")
        self._place()

    def mouse_is_away(self):
        if self.win is None:
            return False
        px, py = self.root.winfo_pointerxy()
        ox, oy = self.origin
        inside_origin = math.hypot(px - ox, py - oy) <= DISMISS_RADIUS
        if inside_origin or self.is_cursor_inside():
            self.away_since = None
            return False
        now = time.monotonic()
        if self.away_since is None:
            self.away_since = now
            return False
        return (now - self.away_since) >= 0.18


# ---------------- Native GTK 3 Popup (Linux fallback when python3-tk is missing) ----------------
class GtkPopup:
    _css_loaded = False

    def __init__(self):
        self.win = None
        self.origin = (0, 0)
        self.away_since = None
        self.current_target = None
        self._ensure_css()

    @classmethod
    def _ensure_css(cls):
        if cls._css_loaded:
            return
        css = b"""
        window.st-popup {
            background-color: #0e0b09;
            border: 2px solid #ff6a1a;
            border-radius: 12px;
        }
        .st-box { padding: 14px 16px; }
        .st-brand { color: #ff8a4c; font-weight: 800; font-size: 11px; letter-spacing: 1px; }
        .st-tag { color: #8a8a8a; font-weight: 700; font-size: 11px; }
        .st-card { background-color: #17120e; border-radius: 8px; padding: 10px 12px; }
        .st-target { color: #f5f5f0; font-family: monospace; font-weight: 700; font-size: 14px; }
        .st-key { color: #9ca3af; font-weight: 700; font-size: 12px; }
        .st-val { color: #f5f5f0; font-size: 13px; }
        .st-foot { color: #6b7280; font-size: 11px; }
        button.st-btn {
            background: #261d17; color: #ffb380; border: 1px solid #3a2d24;
            border-radius: 6px; padding: 2px 8px; font-size: 11px; font-weight: 700;
        }
        button.st-close {
            background: transparent; color: #9ca3af; border: none; font-weight: 700; padding: 0 4px;
        }
        """
        provider = Gtk.CssProvider()
        provider.load_from_data(css)
        Gtk.StyleContext.add_provider_for_screen(
            Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
        cls._css_loaded = True

    def pointerxy(self):
        disp = Gdk.Display.get_default()
        if disp is not None:
            seat = disp.get_default_seat()
            if seat is not None:
                ptr = seat.get_pointer()
                if ptr is not None:
                    _, x, y = ptr.get_position()
                    return int(x), int(y)
        return (100, 100)

    def is_open(self):
        return self.win is not None

    def close(self):
        self.away_since = None
        self.current_target = None
        if self.win is not None:
            try:
                self.win.destroy()
            except Exception:
                pass
            self.win = None

    def is_cursor_inside(self):
        if self.win is None:
            return False
        px, py = self.pointerxy()
        wx, wy = self.win.get_position()
        alloc = self.win.get_allocation()
        m = 10
        return wx - m <= px <= wx + alloc.width + m and wy - m <= py <= wy + alloc.height + m

    def _build(self, x, y, title_tag="LOOKUP"):
        self.close()
        self.origin = (x, y)
        w = Gtk.Window(type=Gtk.WindowType.POPUP)
        w.set_decorated(False)
        w.set_keep_above(True)
        w.set_skip_taskbar_hint(True)
        w.set_accept_focus(False)
        w.get_style_context().add_class("st-popup")
        w.connect("key-press-event", lambda _w, ev: self.close() if ev.keyval == Gdk.KEY_Escape else False)

        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        outer.get_style_context().add_class("st-box")
        outer.set_size_request(360, -1)
        w.add(outer)

        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        b = Gtk.Label()
        b.set_markup(f'<span foreground="#ff8a4c" weight="bold">SHADOWTRACE</span> <span foreground="#8a8a8a" weight="bold">· {GLib.markup_escape_text(title_tag)}</span>')
        b.set_halign(Gtk.Align.START)
        head.pack_start(b, True, True, 0)

        cls_btn = Gtk.Button(label="✕")
        cls_btn.get_style_context().add_class("st-close")
        cls_btn.connect("clicked", lambda _b: self.close())
        head.pack_end(cls_btn, False, False, 0)
        outer.pack_start(head, False, False, 0)

        self.win = w
        return outer

    def _place(self):
        self.win.show_all()
        alloc = self.win.get_allocation()
        W = max(360, alloc.width)
        H = max(120, alloc.height)
        x, y = self.origin
        scr = Gdk.Screen.get_default()
        sw, sh = (scr.get_width(), scr.get_height()) if scr else (1920, 1080)
        px = x + 18 if x + 18 + W < sw else x - W - 18
        py = y + 18 if y + 18 + H < sh else y - H - 18
        self.win.move(max(px, 8), max(py, 8))

    def loading(self, x, y, text="Checking…"):
        outer = self._build(x, y, "SCANNING")
        lbl = Gtk.Label()
        lbl.set_markup(f'<span foreground="#ffb380" weight="bold" size="large">{GLib.markup_escape_text(text)}</span>')
        lbl.set_halign(Gtk.Align.START)
        lbl.set_line_wrap(True)
        outer.pack_start(lbl, False, False, 4)
        self._place()

    def message(self, x, y, text, color="#f87171"):
        outer = self._build(x, y, "NOTICE")
        lbl = Gtk.Label()
        lbl.set_markup(f'<span foreground="{color}" weight="bold">{GLib.markup_escape_text(text)}</span>')
        lbl.set_halign(Gtk.Align.START)
        lbl.set_line_wrap(True)
        outer.pack_start(lbl, False, False, 2)
        foot = Gtk.Label()
        foot.set_markup('<span foreground="#6b7280" size="small">Move cursor away or click ✕ to close</span>')
        foot.set_halign(Gtk.Align.START)
        outer.pack_start(foot, False, False, 0)
        self._place()

    def _detail_row(self, grid, row_idx, key, val, color="#f5f5f0"):
        k_lbl = Gtk.Label()
        k_lbl.set_markup(f'<span foreground="#9ca3af" weight="bold">{GLib.markup_escape_text(key)}</span>')
        k_lbl.set_halign(Gtk.Align.START)
        k_lbl.set_width_chars(11)
        v_lbl = Gtk.Label()
        v_lbl.set_markup(f'<span foreground="{color}">{GLib.markup_escape_text(str(val))}</span>')
        v_lbl.set_halign(Gtk.Align.START)
        v_lbl.set_line_wrap(True)
        v_lbl.set_max_width_chars(34)
        grid.attach(k_lbl, 0, row_idx, 1, 1)
        grid.attach(v_lbl, 1, row_idx, 1, 1)

    def result(self, d):
        x, y = self.origin
        ttype = (d.get("type") or "target").upper()
        outer = self._build(x, y, ttype)
        target_str = str(d.get("target") or "Unknown")

        tbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        tbox.get_style_context().add_class("st-card")
        t_lbl = Gtk.Label(label=f"{ICONS.get(d.get('type'), '🎯')} {target_str[:80]}")
        t_lbl.get_style_context().add_class("st-target")
        t_lbl.set_halign(Gtk.Align.START)
        t_lbl.set_line_wrap(True)
        t_lbl.set_max_width_chars(28)
        tbox.pack_start(t_lbl, True, True, 0)

        copy_btn = Gtk.Button(label="Copy")
        copy_btn.get_style_context().add_class("st-btn")
        def on_copy(_b):
            cb = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
            cb.set_text(target_str, -1)
            copy_btn.set_label("Copied!")
        copy_btn.connect("clicked", on_copy)
        tbox.pack_end(copy_btn, False, False, 0)
        outer.pack_start(tbox, False, False, 0)

        v = verdict(d)
        fg_col, _ = COLORS.get(v, ("#f5f5f0", "#262626"))
        sc = d.get("abuse_score", -1)
        score_txt = f"Score: {sc} / 100" if sc >= 0 else "Score: N/A"

        rep_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        v_lbl = Gtk.Label()
        v_lbl.set_markup(f'<span foreground="{fg_col}" weight="bold" size="large">{GLib.markup_escape_text(v.upper())}</span>')
        s_lbl = Gtk.Label()
        s_lbl.set_markup(f'<span foreground="{fg_col}" font_family="monospace" weight="bold">{GLib.markup_escape_text(score_txt)}</span>')
        rep_box.pack_start(v_lbl, False, False, 0)
        rep_box.pack_end(s_lbl, False, False, 0)
        outer.pack_start(rep_box, False, False, 2)

        details_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        details_box.get_style_context().add_class("st-card")
        grid = Gtk.Grid(column_spacing=10, row_spacing=5)
        details_box.pack_start(grid, False, False, 0)

        detail = d.get("detail") or "Unknown"
        domain_val = detail[:65] if detail not in ("Unknown", "N/A", "") else "—"
        country_name = d.get("country_name") or "Unknown"
        country_val = f"{flag(d.get('country_code'))} {country_name}"

        idx = 0
        self._detail_row(grid, idx, "Reputation", v, fg_col); idx += 1
        self._detail_row(grid, idx, "Domain", domain_val, "#ff9e68" if domain_val != "—" else "#8a8a8a"); idx += 1
        self._detail_row(grid, idx, "Country", country_val, "#f5f5f0" if country_name != "Unknown" else "#8a8a8a"); idx += 1
        isp = d.get("isp")
        if isp not in (None, "", "N/A", "Unknown"):
            self._detail_row(grid, idx, "ISP / Org", str(isp)[:55], "#d4d4d4"); idx += 1
        reports = d.get("total_reports")
        if reports:
            self._detail_row(grid, idx, "Reports", str(reports), "#d4d4d4")

        outer.pack_start(details_box, False, False, 0)

        foot = Gtk.Label()
        foot.set_markup('<span foreground="#6b7280" size="small">Move cursor away or click ✕ to close</span>')
        foot.set_halign(Gtk.Align.START)
        outer.pack_start(foot, False, False, 0)
        self._place()

    def mouse_is_away(self):
        if self.win is None:
            return False
        px, py = self.pointerxy()
        ox, oy = self.origin
        inside_origin = math.hypot(px - ox, py - oy) <= DISMISS_RADIUS
        if inside_origin or self.is_cursor_inside():
            self.away_since = None
            return False
        now = time.monotonic()
        if self.away_since is None:
            self.away_since = now
            return False
        return (now - self.away_since) >= 0.18


# ---------------- Box Select Overlay + Results Panel (Tkinter) ----------------
class TkBoxSession:
    BG = "#0e0b09"
    CARD = "#17120e"
    BORDER = "#ff6a1a"

    def __init__(self, root):
        self.root = root
        self.overlay = None
        self.res_win = None
        self.rows = []
        self.row_widgets = []
        self.status_lbl = None
        self.prog_fill = None
        self.prog_track_w = 540

    def is_overlay_open(self):
        return self.overlay is not None

    def close_overlay(self):
        if self.overlay is not None:
            try:
                self.overlay.grab_release()
            except Exception:
                pass
            try:
                self.overlay.destroy()
            except Exception:
                pass
            self.overlay = None

    def close_results(self):
        if self.res_win is not None:
            try:
                self.res_win.destroy()
            except Exception:
                pass
            self.res_win = None

    def open_overlay(self, screen_info, on_selected):
        self.close_overlay()
        full_img, vleft, vtop, vw, vh, scale = screen_info
        ov = tk.Toplevel(self.root)
        ov.overrideredirect(True)
        ov.geometry(f"{vw}x{vh}+{vleft}+{vtop}")
        try:
            ov.attributes("-topmost", True)
            ov.attributes("-alpha", 0.28)
        except Exception:
            pass
        ov.configure(bg="#060403", cursor="crosshair")
        canvas = tk.Canvas(ov, bg="#060403", highlightthickness=0, cursor="crosshair")
        canvas.pack(fill="both", expand=True)

        canvas.create_text(
            vw // 2, 28,
            text="ShadowTrace Box Select · Drag a box over indicators · Press Esc to cancel",
            fill="#ffb380", font=(UI_FONT, 11, "bold"),
        )

        drag = {"sx": 0, "sy": 0, "rect": None, "lbl": None, "active": False}

        def cancel(_e=None):
            self.close_overlay()

        def on_down(e):
            drag["sx"], drag["sy"], drag["active"] = e.x, e.y, True

        def on_move(e):
            if not drag["active"]:
                return
            if drag["rect"]:
                canvas.delete(drag["rect"])
            if drag["lbl"]:
                canvas.delete(drag["lbl"])
            x1, y1 = min(drag["sx"], e.x), min(drag["sy"], e.y)
            x2, y2 = max(drag["sx"], e.x), max(drag["sy"], e.y)
            drag["rect"] = canvas.create_rectangle(x1, y1, x2, y2, outline="#ff7024", width=2, fill="#ff7024", stipple="gray12")
            drag["lbl"] = canvas.create_text(x2 - 4, y2 + 12, text=f"{x2 - x1} × {y2 - y1}", fill="#ffb380", anchor="ne", font=(MONO_FONT, 9, "bold"))

        def on_up(e):
            if not drag["active"]:
                return
            drag["active"] = False
            x1, y1 = min(drag["sx"], e.x), min(drag["sy"], e.y)
            x2, y2 = max(drag["sx"], e.x), max(drag["sy"], e.y)
            self.close_overlay()
            if (x2 - x1) < 8 or (y2 - y1) < 8:
                return
            crop = full_img.crop((int(x1 * scale), int(y1 * scale), int(x2 * scale), int(y2 * scale)))
            on_selected(crop, vleft + x1, vtop + y1)

        ov.bind("<Escape>", cancel)
        ov.bind("<Button-3>", cancel)
        canvas.bind("<ButtonPress-1>", on_down)
        canvas.bind("<B1-Motion>", on_move)
        canvas.bind("<ButtonRelease-1>", on_up)
        ov.lift()
        ov.focus_force()
        try:
            ov.grab_set()
        except Exception:
            pass
        self.overlay = ov

    def show_results(self, items, ox, oy, on_select_again=None):
        self.close_results()
        self.rows = [
            {
                "indicator": it["indicator"],
                "type": it["type"],
                "verdict": "pending",
                "country_code": "",
                "country_name": "Unknown",
                "domain": "—",
                "source": "—",
                "abuse_score": -1,
            }
            for it in items
        ]
        self.row_widgets = []

        w = tk.Toplevel(self.root)
        w.title("ShadowTrace · Box Select Results")
        w.overrideredirect(True)
        w.configure(bg="#3a2315")
        try:
            w.attributes("-topmost", True)
        except Exception:
            pass
        w.bind("<Escape>", lambda _e: self.close_results())

        outer = tk.Frame(w, bg=self.BG, padx=18, pady=16)
        outer.pack(padx=1.5, pady=1.5, fill="both", expand=True)

        head = tk.Frame(outer, bg=self.BG)
        head.pack(fill="x", pady=(0, 10))
        badge = tk.Label(head, text=" [ ] ", fg="#ff8a4c", bg="#26160d", padx=6, pady=4, font=(MONO_FONT, 10, "bold"))
        badge.pack(side="left", padx=(0, 10))
        title_col = tk.Frame(head, bg=self.BG)
        title_col.pack(side="left", fill="x", expand=True)
        tk.Label(title_col, text="Box Select Results", fg="#f5f5f0", bg=self.BG, anchor="w", font=(UI_FONT, 12, "bold")).pack(anchor="w")
        n = len(self.rows)
        tk.Label(
            title_col,
            text=f"{n} unique indicator{'' if n == 1 else 's'} extracted · Only indicators sent to reputation APIs",
            fg="#9ca3af", bg=self.BG, anchor="w", font=(UI_FONT, 8),
        ).pack(anchor="w")
        close_lbl = tk.Label(head, text=" ✕ ", fg="#9ca3af", bg="#1a1512", padx=6, pady=3, cursor="hand2", font=(UI_FONT, 10, "bold"))
        close_lbl.pack(side="right")
        close_lbl.bind("<Button-1>", lambda _e: self.close_results())

        prog_hdr = tk.Frame(outer, bg=self.BG)
        prog_hdr.pack(fill="x", pady=(0, 4))
        self.status_lbl = tk.Label(prog_hdr, text=f"Checking 0 / {n} indicators (rate-limit paced)…", fg="#e5e5e5", bg=self.BG, anchor="w", font=(UI_FONT, 9))
        self.status_lbl.pack(side="left")
        self.pct_lbl = tk.Label(prog_hdr, text="0%", fg="#e5e5e5", bg=self.BG, font=(MONO_FONT, 9, "bold"))
        self.pct_lbl.pack(side="right")

        self.prog_track_w = 900
        track = tk.Frame(outer, bg="#241d18", width=self.prog_track_w, height=6)
        track.pack(fill="x", pady=(0, 12))
        track.pack_propagate(False)
        self.prog_fill = tk.Frame(track, bg="#ff7024", width=2, height=6)
        self.prog_fill.pack(side="left", fill="y")

        list_wrap = tk.Frame(outer, bg="#120e0b", padx=10, pady=8, highlightbackground="#26201c", highlightthickness=1)
        list_wrap.pack(fill="both", expand=True, pady=(0, 12))

        hdr = tk.Frame(list_wrap, bg="#17120e")
        hdr.pack(fill="x", pady=(0, 6))
        for txt, width in (("Indicator", 30), ("Type", 9), ("Verdict", 11), ("Country", 16), ("Domain", 22), ("Source", 13), ("Score", 7)):
            tk.Label(hdr, text=txt, fg="#9ca3af", bg="#17120e", width=width, anchor="w", font=(UI_FONT, 8, "bold")).pack(side="left", padx=3, pady=4)

        for r in self.rows[:20]:
            rf = tk.Frame(list_wrap, bg="#120e0b")
            rf.pack(fill="x", pady=3)
            ind = r["indicator"]
            ind_disp = ind if len(ind) <= 30 else ind[:27] + "…"
            tk.Label(rf, text=ind_disp, fg="#f5f5f0", bg="#120e0b", width=30, anchor="w", font=(MONO_FONT, 9)).pack(side="left", padx=3)
            tk.Label(rf, text=f" {ICONS.get(r['type'], '🎯')} {r['type'].upper()} ", fg="#e5e5e5", bg="#1f1915", width=9, anchor="w", font=(UI_FONT, 8, "bold")).pack(side="left", padx=3)
            vl = tk.Label(rf, text="Checking…", fg="#ffb380", bg="#1f1610", width=11, anchor="w", font=(UI_FONT, 8, "bold"))
            vl.pack(side="left", padx=3)
            cn_lbl = tk.Label(rf, text="—", fg="#d4d4d4", bg="#120e0b", width=16, anchor="w", font=(UI_FONT, 8))
            cn_lbl.pack(side="left", padx=3)
            dom_lbl = tk.Label(rf, text="—", fg="#ff9e68", bg="#120e0b", width=22, anchor="w", font=(MONO_FONT, 8))
            dom_lbl.pack(side="left", padx=3)
            sl = tk.Label(rf, text="—", fg="#9ca3af", bg="#120e0b", width=13, anchor="w", font=(UI_FONT, 8))
            sl.pack(side="left", padx=3)
            scl = tk.Label(rf, text="—", fg="#9ca3af", bg="#120e0b", width=7, anchor="w", font=(MONO_FONT, 8))
            scl.pack(side="left", padx=3)
            self.row_widgets.append((vl, cn_lbl, dom_lbl, sl, scl))

        if len(self.rows) > 20:
            tk.Label(list_wrap, text=f"…and {len(self.rows) - 20} more (use Copy or Export CSV for full list)", fg="#9ca3af", bg="#120e0b", font=(UI_FONT, 8)).pack(anchor="w", pady=(4, 0))

        foot = tk.Frame(outer, bg=self.BG)
        foot.pack(fill="x")
        if on_select_again:
            again_btn = tk.Button(
                foot, text="[ ] Select Again", bg="#26201c", fg="#f5f5f0", relief="flat", padx=12, pady=6, cursor="hand2", font=(UI_FONT, 9, "bold"),
                command=lambda: (self.close_results(), on_select_again()),
            )
            again_btn.pack(side="left", padx=(0, 8))
        copy_btn = tk.Button(foot, text="Copy", bg="#26201c", fg="#f5f5f0", relief="flat", padx=12, pady=6, cursor="hand2", font=(UI_FONT, 9, "bold"))
        copy_btn.pack(side="left", padx=(0, 8))
        csv_btn = tk.Button(foot, text="Export CSV", bg="#ff571a", fg="#ffffff", relief="flat", padx=14, pady=6, cursor="hand2", font=(UI_FONT, 9, "bold"))
        csv_btn.pack(side="left")
        msg_lbl = tk.Label(foot, text="", fg="#34d399", bg=self.BG, font=(UI_FONT, 8))
        msg_lbl.pack(side="right")

        def do_copy():
            lines = ["Indicator\tType\tVerdict\tCountry\tDomain\tSource\tScore"]
            for r in self.rows:
                sc = r.get("abuse_score", -1)
                cn = r.get("country_name") or "Unknown"
                dom = r.get("domain") or "Unknown"
                lines.append(
                    f"{r.get('indicator')}\t{str(r.get('type', '')).upper()}\t{verdict(r).lower()}\t"
                    f"{cn if cn not in ('', '—') else 'Unknown'}\t{dom if dom not in ('', '—', 'N/A') else 'Unknown'}\t"
                    f"{r.get('source', 'None')}\t{sc if sc >= 0 else 'N/A'}"
                )
            self.root.clipboard_clear()
            self.root.clipboard_append("\n".join(lines))
            msg_lbl.config(text="Copied to clipboard")

        def do_csv():
            path = write_box_csv(self.rows)
            msg_lbl.config(text=f"Saved: {Path(path).name}")

        copy_btn.config(command=do_copy)
        csv_btn.config(command=do_csv)

        w.update_idletasks()
        sw, sh = w.winfo_screenwidth(), w.winfo_screenheight()
        W, H = w.winfo_reqwidth(), w.winfo_reqheight()
        px = max(12, min(ox, sw - W - 12))
        py = max(12, min(oy, sh - H - 12))
        w.geometry(f"+{px}+{py}")
        w.lift()
        w.focus_force()
        self.res_win = w

    def update_progress(self, index, completed, total, result):
        if self.res_win is None:
            return
        if 0 <= index < len(self.rows):
            self.rows[index] = {
                "indicator": result.get("ip") or self.rows[index]["indicator"],
                "type": result.get("type") or self.rows[index]["type"],
                "verdict": result.get("verdict") or verdict(result).lower(),
                "country_code": result.get("country_code") or "",
                "country_name": result.get("country_name") or "Unknown",
                "domain": result.get("domain") or "Unknown",
                "source": result.get("source") or "None",
                "abuse_score": result.get("abuse_score", -1),
            }
            if index < len(self.row_widgets):
                vl, cn_lbl, dom_lbl, sl, scl = self.row_widgets[index]
                v = verdict(self.rows[index])
                fg, bg = COLORS.get(v, ("#d1d5db", "#262626"))
                sc = self.rows[index]["abuse_score"]
                cn = self.rows[index]["country_name"]
                cc = self.rows[index]["country_code"]
                dom = self.rows[index]["domain"]
                cn_txt = f"{flag(cc)} {cn}"[:18] if cn and cn != "Unknown" else "—"
                dom_txt = (dom[:20] + "…" if len(dom) > 21 else dom) if dom and dom not in ("Unknown", "N/A", "—") else "—"
                vl.config(text=f" {v} ", fg=fg, bg=bg)
                cn_lbl.config(text=cn_txt, fg="#f5f5f0" if cn_txt != "—" else "#8a8a8a")
                dom_lbl.config(text=dom_txt, fg="#ff9e68" if dom_txt != "—" else "#8a8a8a")
                sl.config(text=str(self.rows[index]["source"])[:15])
                scl.config(text=f"{sc}/100" if sc >= 0 else "—", fg="#e5e5e5" if sc >= 0 else "#9ca3af")
        if self.status_lbl:
            txt = f"Completed {completed} / {total} indicators" if completed >= total else f"Checking {completed} / {total} indicators (rate-limit paced)…"
            self.status_lbl.config(text=txt)
        if getattr(self, "pct_lbl", None) and total > 0:
            self.pct_lbl.config(text=f"{int(round(100 * completed / total))}%")
        if self.prog_fill and total > 0:
            self.prog_fill.config(width=max(4, int(self.prog_track_w * completed / total)))


# ---------------- Box Select Overlay + Results Panel (GTK 3) ----------------
class GtkBoxSession:
    _box_css_loaded = False

    def __init__(self):
        self.overlay = None
        self.res_win = None
        self.rows = []
        self.row_widgets = []
        self.progress_bar = None
        self.status_lbl = None
        self.pct_lbl = None
        self._ensure_box_css()

    @classmethod
    def _ensure_box_css(cls):
        if cls._box_css_loaded:
            return
        css = b"""
        window.st-box-win {
            background-color: #0e0b09;
            border: 1.5px solid #59331d;
            border-radius: 16px;
        }
        .st-box-root { padding: 16px 18px; }
        .st-box-badge {
            background-color: #26160d;
            border: 1px solid #5c3118;
            border-radius: 9px;
            color: #ff8a4c;
            font-weight: 800;
            padding: 6px 10px;
        }
        .st-box-title { color: #f5f5f0; font-size: 16px; font-weight: 800; }
        .st-box-sub { color: #9ca3af; font-size: 12px; }
        .st-box-prog-lbl { color: #e5e5e5; font-size: 12px; }
        progressbar.st-prog trough {
            min-height: 7px;
            border-radius: 99px;
            background-color: #241d18;
        }
        progressbar.st-prog progress {
            min-height: 7px;
            border-radius: 99px;
            background-image: linear-gradient(90deg, #ff571a, #ff9e68);
        }
        .st-table-card {
            background-color: #120e0b;
            border: 1px solid #26201c;
            border-radius: 12px;
        }
        .st-table-hdr {
            background-color: #17120e;
            border-bottom: 1px solid #26201c;
            padding: 8px 12px;
        }
        .st-th { color: #9ca3af; font-size: 11px; font-weight: 700; }
        .st-row {
            border-bottom: 1px solid #1d1815;
            padding: 7px 12px;
        }
        .st-ind { color: #f5f5f0; font-family: monospace; font-size: 12px; }
        .st-type-pill {
            background-color: #1f1915;
            border: 1px solid #2e2824;
            border-radius: 99px;
            color: #e5e5e5;
            font-size: 11px;
            font-weight: 700;
            padding: 2px 8px;
        }
        .st-verdict-pending { color: #ffb380; font-size: 11px; font-weight: 600; }
        .st-verdict-pill {
            border-radius: 99px;
            font-size: 11px;
            font-weight: 700;
            padding: 2px 9px;
        }
        .st-src { color: #d4d4d4; font-size: 12px; }
        .st-country { color: #f5f5f0; font-size: 12px; }
        .st-domain { color: #ff9e68; font-family: monospace; font-size: 12px; }
        .st-score { color: #d4d4d4; font-family: monospace; font-size: 12px; }
        button.st-btn-sec {
            background: #26201c; color: #f5f5f0; border: 1px solid #38312c;
            border-radius: 99px; padding: 6px 14px; font-size: 12px; font-weight: 700;
        }
        button.st-btn-pri {
            background: #ff571a; color: #ffffff; border: 1px solid #ff7024;
            border-radius: 99px; padding: 6px 16px; font-size: 12px; font-weight: 700;
        }
        button.st-box-close {
            background: #1a1512; color: #9ca3af; border: 1px solid #2e2824;
            border-radius: 99px; padding: 4px 9px; font-weight: 700;
        }
        """
        provider = Gtk.CssProvider()
        provider.load_from_data(css)
        Gtk.StyleContext.add_provider_for_screen(
            Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
        cls._box_css_loaded = True

    def is_overlay_open(self):
        return self.overlay is not None

    def close_overlay(self):
        if self.overlay is not None:
            try:
                disp = Gdk.Display.get_default()
                seat = disp.get_default_seat() if disp else None
                if seat is not None:
                    seat.ungrab()
            except Exception:
                pass
            try:
                self.overlay.destroy()
            except Exception:
                pass
            self.overlay = None

    def close_results(self):
        if self.res_win is not None:
            try:
                self.res_win.destroy()
            except Exception:
                pass
            self.res_win = None

    def open_overlay(self, screen_info, on_selected):
        self.close_overlay()
        full_img, vleft, vtop, vw, vh, scale = screen_info
        ov = Gtk.Window(type=Gtk.WindowType.TOPLEVEL)
        ov.set_decorated(False)
        ov.set_keep_above(True)
        ov.set_skip_taskbar_hint(True)
        ov.set_app_paintable(True)
        screen = ov.get_screen()
        visual = screen.get_rgba_visual()
        if visual is not None:
            ov.set_visual(visual)
        ov.resize(vw, vh)
        ov.move(vleft, vtop)

        area = Gtk.DrawingArea()
        area.add_events(
            Gdk.EventMask.BUTTON_PRESS_MASK
            | Gdk.EventMask.BUTTON_RELEASE_MASK
            | Gdk.EventMask.POINTER_MOTION_MASK
            | Gdk.EventMask.KEY_PRESS_MASK
        )
        ov.add(area)

        drag = {"sx": 0, "sy": 0, "cx": 0, "cy": 0, "active": False}

        def on_draw(_w, cr):
            cr.set_source_rgba(0.03, 0.02, 0.015, 0.42)
            cr.paint()
            # Banner
            cr.set_source_rgba(0.06, 0.04, 0.035, 0.92)
            cr.rectangle(vw / 2 - 250, 14, 500, 32)
            cr.fill()
            cr.set_source_rgba(1.0, 0.7, 0.5, 1.0)
            cr.set_font_size(13)
            cr.move_to(vw / 2 - 230, 35)
            cr.show_text("ShadowTrace Box Select · Drag a box · Press Esc to cancel")

            if drag["active"]:
                x1, y1 = min(drag["sx"], drag["cx"]), min(drag["sy"], drag["cy"])
                x2, y2 = max(drag["sx"], drag["cx"]), max(drag["sy"], drag["cy"])
                w, h = x2 - x1, y2 - y1
                cr.set_source_rgba(1.0, 0.44, 0.14, 0.16)
                cr.rectangle(x1, y1, w, h)
                cr.fill()
                cr.set_source_rgba(1.0, 0.44, 0.14, 0.95)
                cr.set_line_width(2.0)
                cr.rectangle(x1, y1, w, h)
                cr.stroke()

        def on_press(_w, ev):
            if ev.button == 3:
                self.close_overlay()
                return True
            if ev.button == 1:
                drag["sx"] = drag["cx"] = int(ev.x)
                drag["sy"] = drag["cy"] = int(ev.y)
                drag["active"] = True
                area.queue_draw()
            return True

        def on_motion(_w, ev):
            if drag["active"]:
                drag["cx"], drag["cy"] = int(ev.x), int(ev.y)
                area.queue_draw()
            return True

        def on_release(_w, ev):
            if not drag["active"] or ev.button != 1:
                return True
            drag["active"] = False
            x1, y1 = min(drag["sx"], int(ev.x)), min(drag["sy"], int(ev.y))
            x2, y2 = max(drag["sx"], int(ev.x)), max(drag["sy"], int(ev.y))
            self.close_overlay()
            if (x2 - x1) < 8 or (y2 - y1) < 8:
                return True
            crop = full_img.crop((int(x1 * scale), int(y1 * scale), int(x2 * scale), int(y2 * scale)))
            on_selected(crop, vleft + x1, vtop + y1)
            return True

        def on_key(_w, ev):
            if ev.keyval == Gdk.KEY_Escape:
                self.close_overlay()
                return True
            return False

        area.connect("draw", on_draw)
        area.connect("button-press-event", on_press)
        area.connect("motion-notify-event", on_motion)
        area.connect("button-release-event", on_release)
        ov.set_accept_focus(True)
        ov.connect("key-press-event", on_key)
        ov.show_all()
        if ov.get_window():
            ov.get_window().set_cursor(Gdk.Cursor.new_from_name(Gdk.Display.get_default(), "crosshair"))
            try:
                seat = Gdk.Display.get_default().get_default_seat()
                if seat is not None:
                    seat.grab(ov.get_window(), Gdk.SeatCapabilities.ALL, True, None, None, None)
            except Exception:
                pass
        ov.present_with_time(Gdk.CURRENT_TIME)
        ov.grab_focus()
        self.overlay = ov

    def show_results(self, items, ox, oy, on_select_again=None):
        self.close_results()
        self.rows = [
            {
                "indicator": it["indicator"],
                "type": it["type"],
                "verdict": "pending",
                "country_code": "",
                "country_name": "Unknown",
                "domain": "—",
                "source": "—",
                "abuse_score": -1,
            }
            for it in items
        ]
        self.row_widgets = []

        w = Gtk.Window(title="ShadowTrace · Box Select Results")
        w.set_default_size(980, 460)
        w.set_decorated(False)
        w.set_keep_above(True)
        w.get_style_context().add_class("st-box-win")
        w.connect("key-press-event", lambda _w, ev: self.close_results() if ev.keyval == Gdk.KEY_Escape else False)

        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        vbox.get_style_context().add_class("st-box-root")
        w.add(vbox)

        # Header
        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        badge = Gtk.Label(label="[ ]")
        badge.get_style_context().add_class("st-box-badge")
        head.pack_start(badge, False, False, 0)

        titles = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        t_lbl = Gtk.Label(label="Box Select Results")
        t_lbl.set_halign(Gtk.Align.START)
        t_lbl.get_style_context().add_class("st-box-title")
        n = len(self.rows)
        s_lbl = Gtk.Label(label=f"{n} unique indicator{'' if n == 1 else 's'} extracted · Only indicators sent to reputation APIs")
        s_lbl.set_halign(Gtk.Align.START)
        s_lbl.get_style_context().add_class("st-box-sub")
        titles.pack_start(t_lbl, False, False, 0)
        titles.pack_start(s_lbl, False, False, 0)
        head.pack_start(titles, True, True, 0)

        close_btn = Gtk.Button(label="✕")
        close_btn.get_style_context().add_class("st-box-close")
        close_btn.connect("clicked", lambda _b: self.close_results())
        head.pack_end(close_btn, False, False, 0)
        vbox.pack_start(head, False, False, 0)

        # Progress header + bar
        prog_hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.status_lbl = Gtk.Label(label=f"Checking 0 / {n} indicators (rate-limit paced)…")
        self.status_lbl.set_halign(Gtk.Align.START)
        self.status_lbl.get_style_context().add_class("st-box-prog-lbl")
        self.pct_lbl = Gtk.Label(label="0%")
        self.pct_lbl.get_style_context().add_class("st-box-prog-lbl")
        prog_hdr.pack_start(self.status_lbl, True, True, 0)
        prog_hdr.pack_end(self.pct_lbl, False, False, 0)
        vbox.pack_start(prog_hdr, False, False, 0)

        self.progress_bar = Gtk.ProgressBar()
        self.progress_bar.get_style_context().add_class("st-prog")
        vbox.pack_start(self.progress_bar, False, False, 0)

        # Table card
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        card.get_style_context().add_class("st-table-card")

        hdr_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        hdr_row.get_style_context().add_class("st-table-hdr")
        for title_txt, wchars, expand in (("Indicator", 26, True), ("Type", 9, False), ("Verdict", 11, False), ("Country", 15, False), ("Domain", 20, False), ("Source", 13, False), ("Score", 7, False)):
            hl = Gtk.Label(label=title_txt)
            hl.set_halign(Gtk.Align.START)
            hl.set_width_chars(wchars)
            hl.get_style_context().add_class("st-th")
            hdr_row.pack_start(hl, expand, expand, 0)
        card.pack_start(hdr_row, False, False, 0)

        list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        for r in self.rows:
            row_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            row_box.get_style_context().add_class("st-row")

            ind_lbl = Gtk.Label(label=r["indicator"])
            ind_lbl.set_halign(Gtk.Align.START)
            ind_lbl.set_line_wrap(True)
            ind_lbl.set_max_width_chars(28)
            ind_lbl.set_width_chars(26)
            ind_lbl.get_style_context().add_class("st-ind")

            type_lbl = Gtk.Label(label=f"{ICONS.get(r['type'], '🎯')} {r['type'].upper()}")
            type_lbl.set_halign(Gtk.Align.START)
            type_lbl.set_width_chars(9)
            type_lbl.get_style_context().add_class("st-type-pill")

            v_lbl = Gtk.Label(label="Checking…")
            v_lbl.set_halign(Gtk.Align.START)
            v_lbl.set_width_chars(11)
            v_lbl.get_style_context().add_class("st-verdict-pending")

            cn_lbl = Gtk.Label(label="—")
            cn_lbl.set_halign(Gtk.Align.START)
            cn_lbl.set_width_chars(15)
            cn_lbl.set_max_width_chars(17)
            cn_lbl.get_style_context().add_class("st-country")

            dom_lbl = Gtk.Label(label="—")
            dom_lbl.set_halign(Gtk.Align.START)
            dom_lbl.set_line_wrap(True)
            dom_lbl.set_width_chars(20)
            dom_lbl.set_max_width_chars(22)
            dom_lbl.get_style_context().add_class("st-domain")

            src_lbl = Gtk.Label(label="—")
            src_lbl.set_halign(Gtk.Align.START)
            src_lbl.set_width_chars(13)
            src_lbl.get_style_context().add_class("st-src")

            sc_lbl = Gtk.Label(label="—")
            sc_lbl.set_halign(Gtk.Align.START)
            sc_lbl.set_width_chars(7)
            sc_lbl.get_style_context().add_class("st-score")

            row_box.pack_start(ind_lbl, True, True, 0)
            row_box.pack_start(type_lbl, False, False, 0)
            row_box.pack_start(v_lbl, False, False, 0)
            row_box.pack_start(cn_lbl, False, False, 0)
            row_box.pack_start(dom_lbl, False, False, 0)
            row_box.pack_start(src_lbl, False, False, 0)
            row_box.pack_start(sc_lbl, False, False, 0)
            list_box.pack_start(row_box, False, False, 0)
            self.row_widgets.append((v_lbl, cn_lbl, dom_lbl, src_lbl, sc_lbl))

        scroll = Gtk.ScrolledWindow()
        scroll.set_vexpand(True)
        scroll.add(list_box)
        card.pack_start(scroll, True, True, 0)
        vbox.pack_start(card, True, True, 0)

        foot = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        msg_lbl = Gtk.Label(label="")
        msg_lbl.get_style_context().add_class("st-box-sub")

        if on_select_again:
            again_btn = Gtk.Button(label="Select Again")
            again_btn.get_style_context().add_class("st-btn-sec")
            again_btn.connect("clicked", lambda _b: (self.close_results(), on_select_again()))
            foot.pack_start(again_btn, False, False, 0)

        copy_btn = Gtk.Button(label="Copy")
        copy_btn.get_style_context().add_class("st-btn-sec")
        csv_btn = Gtk.Button(label="Export CSV")
        csv_btn.get_style_context().add_class("st-btn-pri")

        def do_copy(_b):
            lines = ["Indicator\tType\tVerdict\tCountry\tDomain\tSource\tScore"]
            for r in self.rows:
                sc = r.get("abuse_score", -1)
                cn = r.get("country_name") or "Unknown"
                dom = r.get("domain") or "Unknown"
                lines.append(
                    f"{r.get('indicator')}\t{str(r.get('type', '')).upper()}\t{verdict(r).lower()}\t"
                    f"{cn if cn not in ('', '—') else 'Unknown'}\t{dom if dom not in ('', '—', 'N/A') else 'Unknown'}\t"
                    f"{r.get('source', 'None')}\t{sc if sc >= 0 else 'N/A'}"
                )
            Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text("\n".join(lines), -1)
            msg_lbl.set_text("Copied to clipboard")

        def do_csv(_b):
            path = write_box_csv(self.rows)
            msg_lbl.set_text(f"Saved: {Path(path).name}")

        copy_btn.connect("clicked", do_copy)
        csv_btn.connect("clicked", do_csv)

        foot.pack_start(copy_btn, False, False, 0)
        foot.pack_start(csv_btn, False, False, 0)
        foot.pack_end(msg_lbl, False, False, 0)
        vbox.pack_start(foot, False, False, 0)

        scr = Gdk.Screen.get_default()
        sw, sh = (scr.get_width(), scr.get_height()) if scr else (1920, 1080)
        w.move(max(12, min(ox, sw - 1000)), max(12, min(oy, sh - 480)))
        w.show_all()
        w.present_with_time(Gdk.CURRENT_TIME)
        w.grab_focus()
        self.res_win = w

    def update_progress(self, index, completed, total, result):
        if self.res_win is None:
            return
        if 0 <= index < len(self.rows):
            self.rows[index] = {
                "indicator": result.get("ip") or self.rows[index]["indicator"],
                "type": result.get("type") or self.rows[index]["type"],
                "verdict": result.get("verdict") or verdict(result).lower(),
                "country_code": result.get("country_code") or "",
                "country_name": result.get("country_name") or "Unknown",
                "domain": result.get("domain") or "Unknown",
                "source": result.get("source") or "None",
                "abuse_score": result.get("abuse_score", -1),
            }
            if index < len(self.row_widgets):
                v_lbl, cn_lbl, dom_lbl, src_lbl, sc_lbl = self.row_widgets[index]
                v = verdict(self.rows[index])
                fg, _bg = COLORS.get(v, ("#d1d5db", "#262626"))
                sc = self.rows[index]["abuse_score"]
                cn = self.rows[index]["country_name"]
                cc = self.rows[index]["country_code"]
                dom = self.rows[index]["domain"]
                cn_lbl.set_text(f"{flag(cc)} {cn}" if cn and cn != "Unknown" else "—")
                dom_lbl.set_text(dom if dom and dom not in ("Unknown", "N/A", "—") else "—")
                v_lbl.set_markup(f'<span foreground="{fg}" weight="bold">{GLib.markup_escape_text(v)}</span>')
                src_lbl.set_text(str(self.rows[index]["source"])[:16])
                sc_lbl.set_text(f"{sc}/100" if sc >= 0 else "—")
        if self.status_lbl:
            self.status_lbl.set_text(
                f"Completed {completed} / {total} indicators" if completed >= total else f"Checking {completed} / {total} indicators (rate-limit paced)…"
            )
        if self.pct_lbl and total > 0:
            self.pct_lbl.set_text(f"{int(round(100 * completed / total))}%")
        if self.progress_bar and total > 0:
            self.progress_bar.set_fraction(min(1.0, completed / total))


# ---------------- Dynamic Global Hotkey Manager ----------------
_X11_KEYSYM_ALIASES = {
    "space": "space",
    "tab": "Tab",
    "enter": "Return",
    "return": "Return",
    "esc": "Escape",
    "escape": "Escape",
    "-": "minus",
    "=": "equal",
    "[": "bracketleft",
    "]": "bracketright",
    "\\": "backslash",
    ";": "semicolon",
    "'": "apostrophe",
    ",": "comma",
    ".": "period",
    "/": "slash",
    "`": "grave",
}


def _parse_x11_hotkey(hotkey_str):
    parts = [p.strip("<> ").lower() for p in hotkey_str.split("+") if p.strip()]
    mod = 0
    key_name = "x"
    for p in parts:
        if p in ("ctrl", "control"):
            mod |= (1 << 2)
        elif p in ("alt", "mod1"):
            mod |= (1 << 3)
        elif p == "shift":
            mod |= (1 << 0)
        elif p in ("meta", "super", "cmd"):
            mod |= (1 << 6)
        else:
            if p in _X11_KEYSYM_ALIASES:
                key_name = _X11_KEYSYM_ALIASES[p]
            elif re.match(r"^f\d{1,2}$", p):
                key_name = p.upper()
            else:
                key_name = p
    return mod, key_name


class DynamicHotkeyManager:
    def __init__(self, on_hover, on_box):
        self.on_hover = on_hover
        self.on_box = on_box
        self.current = ()
        self.conflicts = {}
        self._pynput_listener = None
        self._x11_stop = None
        self.backend = None

    def stop(self):
        if self._pynput_listener is not None:
            try:
                self._pynput_listener.stop()
            except Exception:
                pass
            self._pynput_listener = None
        if self._x11_stop is not None:
            self._x11_stop.set()
            self._x11_stop = None

    def bind(self, hover_hk, box_hk):
        if (hover_hk, box_hk) == self.current:
            return self.backend
        self.stop()
        self.current = (hover_hk, box_hk)
        self.conflicts = {}

        if not hover_hk and not box_hk:
            self.backend = "idle"
            return self.backend

        if pynput_keyboard is not None:
            mapping = {}
            if hover_hk:
                mapping[hover_hk] = self.on_hover
            if box_hk:
                if hover_hk and box_hk.lower() == hover_hk.lower():
                    self.conflicts["box"] = box_hk
                else:
                    mapping[box_hk] = self.on_box
            if not mapping:
                self.backend = "pynput-idle"
                return self.backend
            try:
                listener = pynput_keyboard.GlobalHotKeys(mapping)
                listener.start()
                self._pynput_listener = listener
                self.backend = "pynput"
                return self.backend
            except Exception:
                for role, hk_val, fn in (("hover", hover_hk, self.on_hover), ("box", box_hk, self.on_box)):
                    if not hk_val:
                        continue
                    try:
                        probe = pynput_keyboard.GlobalHotKeys({hk_val: fn})
                        probe.start()
                        probe.stop()
                    except Exception:
                        self.conflicts[role] = hk_val
                if not self.conflicts:
                    self.conflicts["box" if box_hk else "hover"] = box_hk or hover_hk
                self.backend = "pynput-error"
                return self.backend

        if IS_LINUX:
            self._bind_x11(hover_hk, box_hk)
            self.backend = "libX11"
            return self.backend

        raise RuntimeError("Install pynput for global hotkeys (pip install -r agent-requirements.txt)")

    def _bind_x11(self, hover_hk, box_hk):
        x11 = ctypes.CDLL("libX11.so.6")
        dpy = x11.XOpenDisplay(None)
        if not dpy:
            raise RuntimeError("Could not open X11 display")
        root = x11.XDefaultRootWindow(dpy)

        last_err = {"code": 0}
        ERR_HANDLER = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)

        class XErrorEvent(ctypes.Structure):
            _fields_ = [
                ("type", ctypes.c_int),
                ("display", ctypes.c_void_p),
                ("resourceid", ctypes.c_ulong),
                ("serial", ctypes.c_ulong),
                ("error_code", ctypes.c_ubyte),
                ("request_code", ctypes.c_ubyte),
                ("minor_code", ctypes.c_ubyte),
            ]

        def _err_cb(_dpy, ev_ptr):
            ev = ctypes.cast(ev_ptr, ctypes.POINTER(XErrorEvent)).contents
            last_err["code"] = int(ev.error_code)
            return 0

        cb_ref = ERR_HANDLER(_err_cb)
        old_handler = x11.XSetErrorHandler(cb_ref)

        bindings = []
        for role, hk_str, fn in (("hover", hover_hk, self.on_hover), ("box", box_hk, self.on_box)):
            if not hk_str:
                continue
            mod, key_name = _parse_x11_hotkey(hk_str)
            keysym = x11.XStringToKeysym(key_name.encode("ascii"))
            keycode = x11.XKeysymToKeycode(dpy, keysym)
            if not keycode:
                continue
            last_err["code"] = 0
            for extra in (0, 2, 16, 18):
                x11.XGrabKey(dpy, keycode, mod | extra, root, 1, 1, 1)
            x11.XSync(dpy, 0)
            if last_err["code"] == 10:  # BadAccess -> already grabbed by another app
                self.conflicts[role] = hk_str
            bindings.append((keycode, mod, fn))

        x11.XSetErrorHandler(old_handler)
        if not bindings:
            x11.XCloseDisplay(dpy)
            return
        stop_ev = threading.Event()
        self._x11_stop = stop_ev
        x11.XPending.argtypes = [ctypes.c_void_p]
        x11.XPending.restype = ctypes.c_int

        class XKeyEvent(ctypes.Structure):
            _fields_ = [
                ("type", ctypes.c_int),
                ("serial", ctypes.c_ulong),
                ("send_event", ctypes.c_int),
                ("display", ctypes.c_void_p),
                ("window", ctypes.c_ulong),
                ("root", ctypes.c_ulong),
                ("subwindow", ctypes.c_ulong),
                ("time", ctypes.c_ulong),
                ("x", ctypes.c_int),
                ("y", ctypes.c_int),
                ("x_root", ctypes.c_int),
                ("y_root", ctypes.c_int),
                ("state", ctypes.c_uint),
                ("keycode", ctypes.c_uint),
            ]

        def loop():
            ev_buf = (ctypes.c_byte * 192)()
            while not stop_ev.is_set():
                if x11.XPending(dpy) > 0:
                    x11.XNextEvent(dpy, ev_buf)
                    kev = ctypes.cast(ev_buf, ctypes.POINTER(XKeyEvent)).contents
                    if kev.type == 2:  # KeyPress
                        clean_state = kev.state & ~(2 | 16)
                        for kc, m, fn in bindings:
                            if kev.keycode == kc and (clean_state & m) == m:
                                fn()
                                break
                else:
                    time.sleep(0.03)
            for kc, m, _fn in bindings:
                for extra in (0, 2, 16, 18):
                    x11.XUngrabKey(dpy, kc, m | extra, root)
            x11.XCloseDisplay(dpy)

        threading.Thread(target=loop, daemon=True).start()


# ---------------- main ----------------
def main():
    ap = argparse.ArgumentParser(description="ShadowTrace hover-lookup helper")
    ap.add_argument("--local", action="store_true", help="launched by server (uses env vars, no token)")
    ap.add_argument("--server", help="ShadowTrace URL, e.g. https://your-shadowtrace-host")
    ap.add_argument("--token", help="Helper token from the web app (remote mode)")
    ap.add_argument("--hotkey", help='Hotkey format, e.g. "<ctrl>+<alt>+x"')
    ap.add_argument("--reset", action="store_true", help="ignore saved config and set up again")
    args = ap.parse_args()

    preflight()
    cfg = load_config(args)
    api = Api(cfg)
    hotkey = cfg["hotkey"]

    if tk is not None:
        ui_mode = "Tkinter"
        root = tk.Tk()
        root.withdraw()
        select_best_fonts(root)
        popup = TkPopup(root)
        box_ui = TkBoxSession(root)
    elif Gtk is not None:
        ui_mode = "GTK3"
        root = None
        popup = GtkPopup()
        box_ui = GtkBoxSession()
    else:
        sys.exit(
            "[helper] No GUI toolkit found (neither tkinter nor GTK3).\n"
            "[helper] On Ubuntu/Debian/Mint run:  sudo apt install python3-tk"
        )

    events = queue.Queue()
    state = {
        "active": False,
        "web_focused": False,
        "hover_mode": "auto",
        "hover_hotkey": hotkey,
        "box_hotkey": DEFAULT_BOX_HOTKEY,
        "gen": 0,
        "box_gen": 0,
    }

    hk_mgr = DynamicHotkeyManager(
        on_hover=lambda: events.put("hover_trigger"),
        on_box=lambda: events.put("box_trigger"),
    )

    def effective_hotkeys():
        # Grab OS-wide hotkeys only when active and another app (not ShadowTrace web tab) has focus
        if not state["active"] or state["web_focused"]:
            return None, None
        hover_bind = state["hover_hotkey"] if state["hover_mode"] == "hotkey" else None
        return hover_bind, state["box_hotkey"]

    try:
        hk_backend = hk_mgr.bind(*effective_hotkeys())
    except Exception as e:
        sys.exit(f"[helper] Hotkey setup failed ({hotkey}): {e}\nRun: pip install -r agent-requirements.txt")

    def poll_state():
        last, fails = None, 0
        while True:
            try:
                st = api.state(hk_mgr.conflicts)
                prev_bind = effective_hotkeys()
                state["active"] = st["active"]
                state["web_focused"] = st["web_focused"]
                state["hover_mode"] = st["hover_mode"]
                state["hover_hotkey"] = st["hover_hotkey"]
                state["box_hotkey"] = st["box_hotkey"]
                if effective_hotkeys() != prev_bind:
                    events.put("rebind_hotkeys")
                fails = 0
                if last != state["active"]:
                    print("[helper] Hover lookup is ACTIVE" if state["active"]
                          else "[helper] Hover lookup is STOPPED (press Start in the web app)")
                    last = state["active"]
            except PermissionError as e:
                state["active"] = False
                if last != "auth":
                    print(f"[helper] {e}"); last = "auth"
            except Exception:
                fails += 1
                state["active"] = False
                if last != "net":
                    print("[helper] Cannot reach the server, retrying…"); last = "net"
                if api.local and fails >= LOCAL_GIVE_UP_AFTER:
                    print("[helper] Server is gone, exiting.")
                    os._exit(0)
            time.sleep(1.2)

    threading.Thread(target=poll_state, daemon=True).start()

    def worker(gen, ox, oy, img, rel, scale, silent_miss=False):
        try:
            target = read_target_at(img, rel, scale)
            if not target:
                if not silent_miss:
                    events.put(("msg", gen, (ox, oy, "No IP, domain, URL or hash found under the cursor")))
                return
            if silent_miss and popup.is_open() and popup.current_target == target:
                return
            cached = api.get_cached(target)
            if cached is not None:
                events.put(("result", gen, (ox, oy, target, cached)))
                return
            events.put(("loading", gen, (ox, oy, target, f"Checking {target[:55]}…")))
            events.put(("result", gen, (ox, oy, target, api.lookup(target))))
        except Exception as e:
            if not silent_miss:
                events.put(("msg", gen, (ox, oy, str(e)[:120])))

    def handle_hover_trigger(silent_miss=False):
        x, y = popup.pointerxy()
        if not state["active"]:
            if not silent_miss:
                popup.message(x, y, "ShadowTrace is stopped. Press Start in the web app.", "#eab308")
            return
        try:
            img, rel, scale = grab_around(x, y)
        except Exception as e:
            if not silent_miss:
                hint = " (on macOS enable Screen Recording; on Linux use an X11 session)" if (IS_MAC or IS_LINUX) else ""
                popup.message(x, y, f"Screen capture failed{hint}: {str(e)[:80]}")
            return
        state["gen"] += 1
        if not silent_miss:
            popup.current_target = None
            popup.loading(x, y, "Reading screen…")
        threading.Thread(target=worker, args=(state["gen"], x, y, img, rel, scale, silent_miss), daemon=True).start()

    def box_worker(bgen, crop_img, ox, oy):
        try:
            text = ocr_full_text(crop_img)
            items = extract_box_indicators(text)
        finally:
            del crop_img
        if not items:
            events.put(("box_empty", bgen, (ox, oy)))
            return
        events.put(("box_open", bgen, (items, ox, oy)))
        try:
            def on_ev(ev):
                if ev.get("type") == "progress" and ev.get("result"):
                    events.put(("box_prog", bgen, (ev.get("index", 0), ev.get("completed", 0), ev.get("total", len(items)), ev["result"])))
            api.box_lookup([it["indicator"] for it in items], on_ev)
        except Exception as e:
            events.put(("msg", state["gen"], (ox, oy, f"Box Select error: {str(e)[:90]}")))

    def handle_box_trigger():
        x, y = popup.pointerxy()
        if not state["active"]:
            popup.message(x, y, "ShadowTrace is stopped. Press Start in the web app.", "#eab308")
            return
        popup.close()
        try:
            screen_info = grab_fullscreen()
        except Exception as e:
            popup.message(x, y, f"Box Select screen capture failed: {str(e)[:80]}")
            return

        def on_selected(crop_img, ox, oy):
            state["box_gen"] += 1
            bgen = state["box_gen"]
            threading.Thread(target=box_worker, args=(bgen, crop_img, ox, oy), daemon=True).start()

        box_ui.open_overlay(screen_info, on_selected)

    dwell = {"x": 0, "y": 0, "since": time.monotonic(), "checked_at": None, "checked_ts": 0.0}

    def process_events():
        try:
            while True:
                ev = events.get_nowait()
                if ev == "hover_trigger":
                    if state["active"] and state["hover_mode"] == "hotkey":
                        handle_hover_trigger(silent_miss=False)
                    continue
                if ev == "box_trigger":
                    handle_box_trigger()
                    continue
                if ev == "rebind_hotkeys":
                    try:
                        hk_mgr.bind(*effective_hotkeys())
                    except Exception:
                        pass
                    continue
                kind, gen, payload = ev
                if kind == "box_empty":
                    ox, oy = payload
                    popup.message(ox, oy, "No IPs, URLs, domains, or hashes found in the selected box.", "#eab308")
                    continue
                if kind == "box_open":
                    if gen == state["box_gen"]:
                        items, ox, oy = payload
                        box_ui.show_results(items, ox, oy, on_select_again=lambda: events.put("box_trigger"))
                    continue
                if kind == "box_prog":
                    if gen == state["box_gen"]:
                        box_ui.update_progress(*payload)
                    continue
                if kind == "close_silent":
                    continue
                if gen != state["gen"]:
                    continue
                if kind == "loading":
                    ox, oy, tgt, msg_txt = payload
                    popup.origin = (ox, oy)
                    popup.current_target = tgt
                    popup.loading(ox, oy, msg_txt)
                elif kind == "msg":
                    ox, oy, msg_txt = payload
                    popup.origin = (ox, oy)
                    popup.current_target = None
                    popup.message(ox, oy, msg_txt, "#eab308")
                elif kind == "result":
                    ox, oy, tgt, res_data = payload
                    popup.origin = (ox, oy)
                    popup.result(res_data)
                    popup.current_target = tgt
        except queue.Empty:
            pass

        if popup.mouse_is_away():
            popup.close()

        # Auto hover mode: detect cursor resting over an indicator (even while another popup is open, unless cursor is inside the popup)
        if state["active"] and state["hover_mode"] == "auto" and not state["web_focused"] and not box_ui.is_overlay_open() and not popup.is_cursor_inside():
            px, py = popup.pointerxy()
            now = time.monotonic()
            if math.hypot(px - dwell["x"], py - dwell["y"]) <= 6:
                if (now - dwell["since"]) >= AUTO_HOVER_DWELL_SEC:
                    last_pt = dwell["checked_at"]
                    if (
                        last_pt is None
                        or math.hypot(px - last_pt[0], py - last_pt[1]) > 14
                        or (not popup.is_open() and (now - dwell["checked_ts"]) > 1.2)
                    ):
                        dwell["checked_at"] = (px, py)
                        dwell["checked_ts"] = now
                        handle_hover_trigger(silent_miss=True)
            else:
                dwell["x"], dwell["y"] = px, py
                dwell["since"] = now

        return True

    print(f"[helper] Running on {SYSTEM} ({ui_mode} / {hk_backend}). Hover: {state['hover_hotkey']} | Box: {state['box_hotkey']}")
    if root is not None:
        def tk_tick():
            process_events()
            root.after(80, tk_tick)
        root.after(80, tk_tick)
        try:
            root.mainloop()
        except KeyboardInterrupt:
            pass
    else:
        GLib.timeout_add(80, process_events)
        try:
            Gtk.main()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
