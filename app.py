"""loc-tracker — dashboard Location Tracker (read-only) untuk Portal Hub.

Stdlib only. Membaca Supabase (tabel loc_*), bukan menulis apa pun.
Port 8095 → https://tracker.mataharijakarta.cloud (tunnel).
Login: token SSO dari portal-hub (`/sso?token=&next=`), fallback NIK + PIN (`/login`).
"""

from __future__ import annotations

import base64
import collections
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENV_FILE = ROOT / ".env"
SECRET_FILE = ROOT / ".secret"

COOKIE = "lt_session"
import mds_sso as mds  # FEAT-025: kuki sesi bersama lintas subdomain
SESSION_TTL = 8 * 3600
MAX_FAILS = 5
FAIL_WINDOW = 600
MAX_BODY = 4096
STALE_HOURS = 24                 # ambang "checkpoint basi", ditulis di UI
JKT = timezone(timedelta(hours=7))


# --------------------------------------------------------------------------- env

def load_env(path: Path = ENV_FILE) -> None:
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if key and key not in os.environ:
            os.environ[key] = val.strip().strip('"').strip("'")


def secret_key() -> bytes:
    if SECRET_FILE.exists():
        data = SECRET_FILE.read_bytes().strip()
        if len(data) >= 32:
            return data
    key = secrets.token_hex(32).encode()
    SECRET_FILE.write_bytes(key)
    return key


load_env()
BASE = (os.environ.get("APP_BASE") or "").rstrip("/")
PORTAL_CHANGE = os.environ.get(
    "PORTAL_CHANGE_URL", "https://control.mataharijakarta.cloud/change-password")
HOST = os.environ.get("LOC_HOST", "127.0.0.1")
PORT = int(os.environ.get("LOC_PORT", "8095"))
SECRET = secret_key()
SB_URL = (os.environ.get("LOC_SB_URL") or "").rstrip("/")
SB_KEY = os.environ.get("LOC_SB_KEY") or ""


def sso_secret() -> bytes:
    value = os.environ.get("SSO_SECRET") or ""
    if len(value) < 32:
        raise RuntimeError("SSO_SECRET belum diset di .env (min 32 char)")
    return value.encode()


# ------------------------------------------------------------------- session

def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64d(txt: str) -> bytes:
    return base64.urlsafe_b64decode(txt + "=" * (-len(txt) % 4))


def sign_session(user: dict) -> str:
    payload = dict(user, exp=int(time.time()) + SESSION_TTL)
    body = _b64e(json.dumps(payload, separators=(",", ":")).encode())
    return f"{body}.{hmac.new(SECRET, body.encode(), hashlib.sha256).hexdigest()}"


def verify_session(token: str | None) -> dict | None:
    if not token or "." not in token:
        return None
    body, _, mac = token.rpartition(".")
    if not hmac.compare_digest(mac, hmac.new(SECRET, body.encode(), hashlib.sha256).hexdigest()):
        return None
    try:
        payload = json.loads(_b64d(body))
    except Exception:
        return None
    if not isinstance(payload, dict) or int(payload.get("exp", 0)) < time.time():
        return None
    return payload


def read_sso(token: str) -> dict | None:
    if not token or "." not in token:
        return None
    body, _, sig = token.rpartition(".")
    if not hmac.compare_digest(sig, hmac.new(sso_secret(), body.encode(), hashlib.sha256).hexdigest()):
        return None
    try:
        data = json.loads(_b64d(body))
    except Exception:
        return None
    if not isinstance(data, dict) or float(data.get("exp", 0)) < time.time():
        return None
    return data if str(data.get("nik") or "").strip() else None


# ------------------------------------------------------------------------ auth

_FAILS: dict[str, list[float]] = {}
_LOCK = threading.Lock()


def too_many(nik: str) -> bool:
    now = time.time()
    with _LOCK:
        hits = [t for t in _FAILS.get(nik, []) if now - t < FAIL_WINDOW]
        _FAILS[nik] = hits
        return len(hits) >= MAX_FAILS


def record_fail(nik: str) -> None:
    with _LOCK:
        _FAILS.setdefault(nik, []).append(time.time())


def sb_get(table: str, params: dict, page: int = 1000) -> list:
    """GET PostgREST dengan pagination Range (default server max-rows 1000)."""
    if not SB_URL or not SB_KEY:
        raise RuntimeError("Supabase belum dikonfigurasi (.env)")
    base = f"{SB_URL}/rest/v1/{table}?" + urllib.parse.urlencode(params)
    out: list = []
    start = 0
    while True:
        req = urllib.request.Request(base, headers={
            "apikey": SB_KEY, "Authorization": f"Bearer {SB_KEY}", "Accept": "application/json",
            "Range-Unit": "items", "Range": f"{start}-{start + page - 1}",
        })
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                chunk = json.loads(resp.read().decode("utf-8", "replace") or "[]")
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"PostgREST {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            raise RuntimeError(f"PostgREST gagal: {type(exc).__name__}") from exc
        if not chunk:
            break
        out.extend(chunk)
        if len(chunk) < page:
            break
        start += page
    return out


def profile_from_row(row: dict) -> dict:
    role = str(row.get("ROLE") or "").strip().upper()
    store = str(row.get("Store_Code") or "").strip()
    return {"nik": str(row.get("ID") or "").strip(), "name": str(row.get("Name") or "").strip(),
            "role": role, "store": store}


def profile_for_nik(nik: str) -> dict | None:
    rows = sb_get("core_employee_master", {
        "select": "ID,Name,ROLE,Store_Code,is_active",
        "ID": f"ilike.{nik.strip().upper()}", "is_active": "eq.true", "limit": "1",
    })
    return profile_from_row(rows[0]) if rows else None


def verify_pin(nik: str, pin: str) -> tuple[dict | None, str]:
    nik = " ".join(nik.split()).upper()
    pin = pin.strip()
    if not nik or not pin:
        return None, "NIK dan PIN wajib diisi."
    if too_many(nik):
        return None, "Terlalu banyak percobaan. Tunggu beberapa menit."
    rows = sb_get("core_employee_master", {
        "select": "ID,Name,ROLE,Store_Code,is_active,Password",
        "ID": f"ilike.{nik}", "is_active": "eq.true", "limit": "1",
    })
    if not rows:
        record_fail(nik)
        return None, "NIK tidak terdaftar atau tidak aktif."
    stored = str(rows[0].get("Password") or "")
    digest = hashlib.sha256(pin.encode()).hexdigest()
    if not stored or not (hmac.compare_digest(stored, pin) or hmac.compare_digest(stored.lower(), digest)):
        record_fail(nik)
        return None, "PIN salah."
    with _LOCK:
        _FAILS.pop(nik, None)
    return profile_from_row(rows[0]), ""


# ----------------------------------------------------------------------- data

def scope(profile: dict, all_stores: list[str]) -> list[str]:
    role = profile.get("role") or ""
    store = profile.get("store") or ""
    if role in ("RM", "ADMIN", "ADM") or store.upper() == "ALL" or not store:
        return all_stores
    return [store] if store in all_stores else [store]


def parse_ts(value) -> datetime | None:
    if not value:
        return None
    txt = str(value).replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(txt)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def period_bounds(key: str) -> tuple[datetime, datetime, str]:
    now = datetime.now(JKT)
    today = now.date()
    if key == "7d":
        return (datetime.combine(today - timedelta(days=6), datetime.min.time(), JKT), now, "7 hari terakhir")
    if key == "30d":
        return (datetime.combine(today - timedelta(days=29), datetime.min.time(), JKT), now, "30 hari terakhir")
    if key == "lastmonth":
        first_this = today.replace(day=1)
        end = first_this - timedelta(days=1)
        start = end.replace(day=1)
        return (datetime.combine(start, datetime.min.time(), JKT),
                datetime.combine(end, datetime.max.time(), JKT),
                start.strftime("%b %Y"))
    first = today.replace(day=1)
    return (datetime.combine(first, datetime.min.time(), JKT), now, "bulan berjalan")


def load_data() -> dict:
    stores = sb_get("core_store_config", {
        "select": "Store_Code,Store_Name,Regional,region,is_active", "limit": "500",
    })
    areas = sb_get("loc_areas", {
        "select": "store_code,area_id,floor,division,target_interval_min,tolerance_min", "limit": "5000",
    })
    logs = sb_get("loc_patrol_logs", {
        "select": "timestamp,user_id,staff_name,store_code,area_id,status_patroli,division_tag",
        "order": "timestamp.desc", "limit": "50000",
    })
    return {"stores": stores, "areas": areas, "logs": logs}


def build_view(profile: dict, data: dict, period: str, store_filter: str) -> dict:
    master = {}
    for s in data["stores"]:
        code = str(s.get("Store_Code") or "").strip()
        if code:
            master[code] = {"name": str(s.get("Store_Name") or "").strip(),
                            "region": str(s.get("region") or s.get("Regional") or "").strip(),
                            "active": bool(s.get("is_active"))}
    # Universe store = kode 3 digit yang benar-benar dipakai app patroli (loc_areas/loc_patrol_logs).
    # is_active di core_store_config TIDAK dipakai: data nyata ada di store Jakarta 3 yang
    # ditandai nonaktif di master, sementara 7 store Jakarta 4 belum punya scan.
    used = set()
    for a in data["areas"]:
        code = str(a.get("store_code") or "").strip()
        if re.fullmatch(r"\d{3}", code):
            used.add(code)
    for r in data["logs"]:
        code = str(r.get("store_code") or "").strip()
        if re.fullmatch(r"\d{3}", code):
            used.add(code)
    stores = {c: master.get(c, {"name": "", "region": "", "active": False}) for c in sorted(used)}
    all_codes = sorted(stores)
    allowed = scope(profile, all_codes)
    sel = store_filter if store_filter in allowed else ""
    active = [sel] if sel else allowed

    areas = [a for a in data["areas"] if str(a.get("store_code") or "").strip() in active]
    total_areas = len(areas)
    area_ids = {str(a.get("area_id") or "").strip() for a in areas}

    since, until, period_label = period_bounds(period)
    logs = []
    for row in data["logs"]:
        ts = parse_ts(row.get("timestamp"))
        if not ts or not (since <= ts <= until):
            continue
        if str(row.get("store_code") or "").strip() not in active:
            continue
        logs.append((ts, row))

    total = len(logs)
    on_time = sum(1 for _, r in logs if str(r.get("status_patroli") or "").strip().lower() == "on-time")
    late = sum(1 for _, r in logs if str(r.get("status_patroli") or "").strip().lower() == "late")
    cross = sum(1 for _, r in logs if str(r.get("division_tag") or "").strip().lower() == "cross-division")
    scanned_areas = {str(r.get("area_id") or "").strip().upper() for _, r in logs}
    coverage = (len(scanned_areas & {a.upper() for a in area_ids}) / total_areas * 100) if total_areas else 0
    supervisors = {str(r.get("user_id") or "").strip() for _, r in logs if str(r.get("user_id") or "").strip()}

    per_day = collections.Counter(ts.astimezone(JKT).date().isoformat() for ts, _ in logs)
    per_hour = collections.Counter(ts.astimezone(JKT).hour for ts, _ in logs)

    per_store = {}
    for code in active:
        per_store[code] = {"code": code, "name": stores.get(code, {}).get("name", code),
                           "areas": sum(1 for a in areas if str(a.get("store_code") or "").strip() == code),
                           "scans": 0, "on_time": 0, "cross": 0, "people": set(), "last": None}
    for ts, r in logs:
        code = str(r.get("store_code") or "").strip()
        bucket = per_store.get(code)
        if not bucket:
            continue
        bucket["scans"] += 1
        if str(r.get("status_patroli") or "").strip().lower() == "on-time":
            bucket["on_time"] += 1
        if str(r.get("division_tag") or "").strip().lower() == "cross-division":
            bucket["cross"] += 1
        uid = str(r.get("user_id") or "").strip()
        if uid:
            bucket["people"].add(uid)
        if not bucket["last"] or ts > bucket["last"]:
            bucket["last"] = ts
    store_rows = sorted(per_store.values(), key=lambda b: b["scans"], reverse=True)

    # checkpoint basi: pakai SEMUA log (bukan hanya periode) untuk cari scan terakhir per area
    last_scan: dict[str, datetime] = {}
    for row in data["logs"]:
        code = str(row.get("store_code") or "").strip()
        if code not in active:
            continue
        ts = parse_ts(row.get("timestamp"))
        aid = str(row.get("area_id") or "").strip().upper()
        if not ts or not aid:
            continue
        if aid not in last_scan or ts > last_scan[aid]:
            last_scan[aid] = ts
    now = datetime.now(JKT)
    stale = []
    for a in areas:
        aid = str(a.get("area_id") or "").strip()
        code = str(a.get("store_code") or "").strip()
        seen = last_scan.get(aid.upper())
        hours = (now - seen.astimezone(JKT)).total_seconds() / 3600 if seen else None
        if hours is None or hours >= STALE_HOURS:
            stale.append({"store": code, "area": aid, "floor": str(a.get("floor") or ""),
                          "hours": None if hours is None else round(hours, 1)})
    stale.sort(key=lambda r: (r["hours"] is None, -(r["hours"] or 0)))

    return {
        "period": period, "period_label": period_label,
        "since": since.strftime("%d %b %H:%M"), "until": until.strftime("%d %b %H:%M"),
        "allowed": allowed, "selected": sel, "active": active,
        "stores": stores,
        "kpi": {
            "total": total, "on_time": on_time, "late": late, "cross": cross,
            "compliance": (on_time / total * 100) if total else 0.0,
            "coverage": coverage, "areas": total_areas,
            "scanned_areas": len(scanned_areas & {a.upper() for a in area_ids}),
            "people": len(supervisors),
            "per_day_avg": (total / len(per_day)) if per_day else 0.0,
        },
        "per_day": sorted(per_day.items()),
        "per_hour": sorted(per_hour.items()),
        "store_rows": store_rows,
        "stale": stale[:15], "stale_total": len(stale),
    }


# ----------------------------------------------------------------------- html

CSS = """
:root{--bg:#f6f6f7;--card:#fff;--ink:#16171a;--muted:#6b7280;--line:#e4e4e7;--accent:#c7141a;
--ok:#0f7a3d;--warn:#b45309;--bad:#b91c1c}
:root[data-theme="light"]{--bg:#f6f6f7;--card:#fff;--ink:#16171a;--muted:#6b7280;--line:#e4e4e7;
--accent:#c7141a;--ok:#0f7a3d;--warn:#b45309;--bad:#b91c1c}
:root[data-theme="dark"]{--bg:#111214;--card:#191a1d;--ink:#ececef;--muted:#9aa0aa;
--line:#2a2c31;--accent:#f2595f;--ok:#4ade80;--warn:#fbbf24;--bad:#f87171}
--ok:#0f7a3d;--warn:#b45309}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#111214;--card:#191a1d;--ink:#ececef;--muted:#9aa0aa;
--line:#2a2c31;--accent:#f2595f;--ok:#4ade80;--warn:#fbbf24}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif}
a{color:var(--accent)}
.top{display:flex;align-items:center;gap:12px;padding:12px 16px;border-bottom:1px solid var(--line);background:var(--card)}
.top h1{margin:0;font-size:15px}
.top .who{margin-left:auto;font-size:12px;color:var(--muted);display:flex;gap:10px;align-items:center}
.wrap{padding:16px;display:flex;flex-direction:column;gap:14px}
.filters{display:flex;gap:8px;flex-wrap:wrap;align-items:center;font-size:12px;color:var(--muted)}
.filters select{background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:6px 8px;font:inherit}
.chip{border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:999px;
padding:5px 11px;font-size:12px;text-decoration:none}
.chip[aria-current="true"]{border-color:var(--accent);color:var(--accent)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.kpi .t{font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.kpi .v{font-size:22px;font-weight:700;margin-top:4px}
.kpi .s{font-size:11px;color:var(--muted);margin-top:2px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px}
.card h2{margin:0 0 10px;font-size:13px;font-weight:650}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
@media (max-width:900px){.grid2{grid-template-columns:1fr}}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th{text-align:left;color:var(--muted);font-weight:600;padding:7px 8px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:7px 8px;border-bottom:1px solid var(--line)}
tr:last-child td{border-bottom:0}
.num{text-align:right;font-variant-numeric:tabular-nums}
.bars{display:flex;align-items:flex-end;gap:3px;height:110px;padding-top:6px}
.bar{flex:1;background:var(--accent);border-radius:3px 3px 0 0;min-height:2px;opacity:.85}
.barlabel{font-size:10px;color:var(--muted);text-align:center;margin-top:4px}
.muted{color:var(--muted)}
.tag{font-size:11px;padding:1px 6px;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
.login{min-height:100vh;display:grid;place-items:center;padding:24px}
.login .box{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:22px;width:100%;max-width:340px}
.login h1{margin:0 0 4px;font-size:16px}
.login p{margin:0 0 14px;color:var(--muted);font-size:12px}
input{width:100%;padding:9px 10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink);font:inherit;margin-bottom:10px}
button{width:100%;padding:10px;border:0;border-radius:8px;background:var(--accent);color:#fff;font:inherit;font-weight:600;cursor:pointer}
.err{color:var(--accent);font-size:12.5px;margin-top:8px}
"""


CHANGE_PW_PAGE = """<!DOCTYPE html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ganti Password</title><style>
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f6f7;font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:#16171a}}
.card{{background:#fff;border:1px solid #e4e4e7;border-radius:10px;padding:28px;width:min(420px,92vw);box-shadow:0 4px 14px rgba(0,0,0,.06)}}
h1{{font-size:16px;margin:0 0 4px}} .sub{{font-size:11px;color:#6b7280;margin:0}}
label{{display:block;font-size:11px;font-weight:600;margin:12px 0 4px}}
input{{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px}}
button{{width:100%;margin-top:18px;padding:11px;background:#c7141a;color:#fff;border:0;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer}}
.err{{color:#991b1b;font-size:12px;margin-top:10px}}</style></head><body>
<form class="card" method="post" action="__BASE__/change-password">
<h1>Ganti Password</h1><p class="sub">Password baru: 6-64 karakter. Berlaku di semua app Matahari.</p>
<label>Password saat ini</label><input name="current" type="password" autocomplete="current-password" required>
<label>Password baru</label><input name="new" type="password" minlength="6" maxlength="64" autocomplete="new-password" required>
<label>Konfirmasi password baru</label><input name="confirm" type="password" autocomplete="new-password" required>
<p class="err">__ERR__</p>
<button type="submit">Simpan Password Baru</button>
</form></body></html>"""


def sb_set_password(nik: str, new_pw: str) -> bool:
    """FEAT-AUTH-SHA256: tulis sha256hex(new) ke core_employee_master (independen, tanpa portal)."""
    if not SB_URL or not SB_KEY:
        return False
    url = f"{SB_URL}/rest/v1/core_employee_master?ID=eq." + urllib.parse.quote(str(nik).strip().upper())
    payload = json.dumps({"Password": hashlib.sha256(new_pw.encode("utf-8")).hexdigest()}).encode()
    req = urllib.request.Request(url, data=payload, method="PATCH", headers={
        "apikey": SB_KEY, "Authorization": f"Bearer {SB_KEY}",
        "Content-Type": "application/json", "Prefer": "return=minimal"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()
        return True
    except Exception:
        return False


def check_current_password(nik: str, cur: str) -> bool:
    """Cocokkan password saat ini terhadap stored (plaintext warisan ATAU sha256hex)."""
    rows = sb_get("core_employee_master", {
        "select": "Password", "ID": f"eq.{str(nik).strip().upper()}", "limit": 1})
    stored = str((rows or [{}])[0].get("Password") or "")
    if not stored or not cur:
        return False
    d = hashlib.sha256(cur.encode("utf-8")).hexdigest()
    return hmac.compare_digest(stored, cur) or hmac.compare_digest(stored.lower(), d)


def page_login(error: str = "", theme: str = "") -> str:
    err = f'<p class="err">{html.escape(error)}</p>' if error else ""
    return f"""<!DOCTYPE html><html lang="id"{f' data-theme="{theme}"' if theme else ""}><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Location Tracker — Masuk</title>
<style>{CSS}</style></head><body><div class="login"><form class="box" method="post" action="{BASE}/login">
<h1>Location Tracker</h1><p>Patrol dashboard. Masuk dengan NIK dan PIN.</p>
<input name="nik" placeholder="NIK" autocomplete="username" required>
<input name="pin" type="password" placeholder="Password" autocomplete="current-password" required>
<button type="submit">Masuk</button>{err}</form></div></body></html>"""


def _fmt_int(n) -> str:
    return f"{int(round(n)):,}".replace(",", ".")


def _pct(v: float) -> str:
    return f"{v:.1f}%".replace(".", ",")


def render_dashboard(view: dict, profile: dict, embed: bool, error: str = "", theme: str = "") -> str:
    k = view["kpi"]
    q = lambda **kw: "?" + urllib.parse.urlencode({**{kk: vv for kk, vv in kw.items() if vv != ""}})

    chips = []
    for key, label in (("mtd", "Bulan ini"), ("7d", "7 hari"), ("30d", "30 hari"), ("lastmonth", "Bulan lalu")):
        chips.append(f'<a class="chip" aria-current="{str(view["period"] == key).lower()}" '
                     f'href="{q(period=key, store=view["selected"], embed="1" if embed else "")}">{label}</a>')

    store_opts = ['<option value="">Semua store</option>'] if len(view["allowed"]) > 1 else []
    for code in view["allowed"]:
        sel = " selected" if code == view["selected"] else ""
        name = view["stores"].get(code, {}).get("name", "")
        store_opts.append(f'<option value="{html.escape(code)}"{sel}>{html.escape(code)} · {html.escape(name)}</option>')

    days = view["per_day"]
    max_day = max((c for _, c in days), default=1)
    day_bars = "".join(
        f'<div class="bar" style="height:{(c / max_day * 100) if max_day else 0:.0f}%" title="{d}: {c}"></div>'
        for d, c in days[-21:])
    day_labels = "".join(f'<div style="flex:1;text-align:center">{d[8:10]}/{d[5:7]}</div>' for d, _ in days[-21:])

    hours = dict(view["per_hour"])
    hour_keys = [h for h in range(6, 23)]
    max_hour = max((hours.get(h, 0) for h in hour_keys), default=1)
    hour_bars = "".join(
        f'<div class="bar" style="height:{(hours.get(h,0)/max_hour*100) if max_hour else 0:.0f}%" title="{h}:00 — {hours.get(h,0)}"></div>'
        for h in hour_keys)
    hour_labels = "".join(f'<div style="flex:1;text-align:center">{h}</div>' for h in hour_keys)

    store_rows = "".join(
        f'<tr><td>{html.escape(b["code"])} · {html.escape(b["name"])}</td>'
        f'<td class="num">{b["areas"]}</td><td class="num">{_fmt_int(b["scans"])}</td>'
        f'<td class="num">{(b["on_time"] / b["scans"] * 100) if b["scans"] else 0:.0f}%</td>'
        f'<td class="num">{b["cross"]}</td><td class="num">{len(b["people"])}</td>'
        f'<td class="muted">{b["last"].astimezone(JKT).strftime("%d %b %H:%M") if b["last"] else "—"}</td></tr>'
        for b in view["store_rows"])

    stale_rows = "".join(
        f'<tr><td>{html.escape(r["area"])}</td><td>{html.escape(r["store"])}</td>'
        f'<td class="muted">{html.escape(r["floor"])}</td>'
        f'<td class="num">{("belum pernah" if r["hours"] is None else str(r["hours"]) + " j")}</td></tr>'
        for r in view["stale"])

    who = f'{html.escape(profile.get("name") or profile.get("nik") or "")} · {html.escape(profile.get("role") or "")}'
    top_bar = "" if embed else f"""<div class="top"><h1>Operations Dashboard</h1>
<span class="tag">read-only</span><span class="who">{who}<a href="{BASE}/logout">Keluar</a></span></div>"""

    err = f'<div class="card"><b>{html.escape(error)}</b></div>' if error else ""

    return f"""<!DOCTYPE html><html lang="id"{f' data-theme="{theme}"' if theme else ""}><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
{"<meta http-equiv=\"refresh\" content=\"120\">" if embed else ""}<title>Operations Dashboard — Location Tracker</title>
<style>{CSS}</style></head><body>
{top_bar}
<div class="wrap">
{err}
<div class="filters"><span>Periode</span>{''.join(chips)}
<form method="get" style="margin-left:auto;display:flex;gap:8px;align-items:center">
<input type="hidden" name="period" value="{html.escape(view["period"])}">
{'<input type="hidden" name="embed" value="1">' if embed else ''}
<select name="store" onchange="this.form.submit()">{''.join(store_opts)}</select>
</form></div>

<div class="kpis">
  <div class="kpi"><div class="t">Total scans</div><div class="v">{_fmt_int(k["total"])}</div><div class="s">{html.escape(view["period_label"])}</div></div>
  <div class="kpi"><div class="t">Compliance rate</div><div class="v">{_pct(k["compliance"])}</div><div class="s">{_fmt_int(k["on_time"])} on-time · {_fmt_int(k["late"])} late</div></div>
  <div class="kpi"><div class="t">Coverage</div><div class="v">{_pct(k["coverage"])}</div><div class="s">{k["scanned_areas"]} dari {k["areas"]} checkpoint</div></div>
  <div class="kpi"><div class="t">Cross-division</div><div class="v">{_fmt_int(k["cross"])}</div><div class="s">scan lintas divisi</div></div>
  <div class="kpi"><div class="t">Supervisor aktif</div><div class="v">{_fmt_int(k["people"])}</div><div class="s">NIK unik discan</div></div>
  <div class="kpi"><div class="t">Checkpoint basi</div><div class="v">{_fmt_int(view["stale_total"])}</div><div class="s">tanpa scan ≥ {STALE_HOURS} jam</div></div>
</div>

<div class="grid2">
  <div class="card"><h2>Scan per hari</h2>
    <div class="bars">{day_bars}</div><div class="bars" style="height:auto;align-items:center;margin-top:2px"><div style="display:flex;width:100%">{day_labels}</div></div>
    <p class="muted" style="font-size:11px;margin:8px 0 0">Rata-rata {k["per_day_avg"]:.1f} scan/hari data · {html.escape(view["since"])} → {html.escape(view["until"])}</p>
  </div>
  <div class="card"><h2>Scan per jam (WIB)</h2>
    <div class="bars">{hour_bars}</div>
    <div class="bars" style="height:auto;align-items:center;margin-top:2px"><div style="display:flex;width:100%">{hour_labels}</div></div>
    <p class="muted" style="font-size:11px;margin:8px 0 0">Distribusi jam patroli dari data {html.escape(view["period_label"])}</p>
  </div>
</div>

<div class="card"><h2>Per store</h2>
<table><thead><tr><th>Store</th><th class="num">Checkpoint</th><th class="num">Scan</th><th class="num">On-time</th><th class="num">Cross-div</th><th class="num">Orang</th><th>Scan terakhir</th></tr></thead>
<tbody>{store_rows or '<tr><td colspan="7" class="muted">Belum ada scan pada periode ini.</td></tr>'}</tbody></table></div>

<div class="card"><h2>Checkpoint perlu perhatian <span class="muted" style="font-weight:400">(top {len(view["stale"])} dari {view["stale_total"]})</span></h2>
<table><thead><tr><th>Checkpoint</th><th>Store</th><th>Lantai</th><th class="num">Tanpa scan</th></tr></thead>
<tbody>{stale_rows or '<tr><td colspan="4" class="muted">Semua checkpoint terpantau.</td></tr>'}</tbody></table></div>

<p class="muted" style="font-size:11px">Sumber: Supabase <code>loc_patrol_logs</code>, <code>loc_areas</code>, <code>core_store_config</code>. Data diinput dari app Location Tracker (Apps Script).</p>
</div></body></html>"""


# --------------------------------------------------------------------- handler

class Handler(BaseHTTPRequestHandler):
    server_version = "LocTracker/1.0"
    protocol_version = "HTTP/1.1"

    def _cookies(self) -> dict:
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def _user(self) -> dict | None:
        return verify_session(self._cookies().get(COOKIE))

    def _send(self, code: int, body: bytes, ctype: str,
              headers: dict | list | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        pairs = (list(headers.items()) if isinstance(headers, dict)
                 else list(headers or []))
        for k, v in pairs:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _html(self, code: int, text: str, headers: dict | None = None) -> None:
        self._send(code, text.encode("utf-8"), "text/html; charset=utf-8", headers)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj).encode(), "application/json; charset=utf-8")

    def _redirect(self, loc: str, headers: dict | list | None = None) -> None:
        pairs = [("Location", loc)]
        if headers:
            pairs += list(headers.items()) if isinstance(headers, dict) else list(headers)
        self._send(303, b"", "text/plain; charset=utf-8", pairs)

    def _sec(self) -> bool:
        return (self.headers.get("X-Forwarded-Proto") or "").lower() == "https"

    def _host(self) -> str:
        return self.headers.get("Host") or ""

    def _mds_clear(self) -> list:
        """FEAT-025: sapu kuki bersama — jalur logout / sso-gagal (anti-loop bootstrap)."""
        return mds.headers(clear=True, host=self._host(), secure=self._sec())

    def _mds_user(self) -> dict | None:
        """Kuki bersama -> profil segar dari master (is_active). None bila invalid."""
        data = mds.read(self._cookies().get(mds.MDS_COOKIE))
        if not data:
            return None
        try:
            profile = profile_for_nik(str(data["nik"]))
        except RuntimeError:
            return None
        if not profile:
            return None
        return {"nik": str(profile.get("nik") or data["nik"]),
                "name": str(profile.get("name") or ""), "role": str(profile.get("role") or ""),
                "store": str(profile.get("store") or "")}

    def _cookie(self, token: str | None, mds_user: dict | None = None,
                clear_mds: bool = False) -> list:
        bits = [f"{COOKIE}={token or ''}", "Path=/", "HttpOnly", "SameSite=Lax",
                f"Max-Age={SESSION_TTL if token else 0}"]
        if self._sec():
            bits.append("Secure")
        out = [("Set-Cookie", "; ".join(bits))]
        out += mds.headers(user=mds_user, clear=clear_mds, host=self._host(), secure=self._sec())
        return out

    def do_GET(self) -> None:  # noqa: N802
        parts = urllib.parse.urlsplit(self.path)
        path = parts.path
        if BASE and path.startswith(BASE):
            path = path[len(BASE):] or "/"
        qs = urllib.parse.parse_qs(parts.query)
        one = lambda k, d="": (qs.get(k) or [d])[0]
        embed = one("embed") == "1"

        if path == "/health":
            return self._json(200, {"status": "ok", "sb": bool(SB_URL and SB_KEY)})
        if path == "/sso":
            data = read_sso(one("token"))
            if not data:
                # token handoff portal (90 dtk) basi — JANGAN sapu kuki bersama 12 jam
                return self._redirect(f"{BASE}/login")
            try:
                profile = profile_for_nik(str(data["nik"]))
            except RuntimeError:
                return self._redirect(f"{BASE}/login")
            if not profile:
                return self._redirect(f"{BASE}/login")
            target = one("next", f"{BASE}/")
            if not target.startswith("/") or target.startswith("//"):
                target = f"{BASE}/"
            return self._redirect(target, self._cookie(sign_session(profile)))
        if path == "/change-password":
            return self._html(200, CHANGE_PW_PAGE.replace("__BASE__", BASE))

        if path == "/login":
            if self._user():
                return self._redirect(f"{BASE}/")
            u = self._mds_user()  # FEAT-025: login sekali, masuk semua app
            if u:
                return self._redirect(f"{BASE}/", self._cookie(sign_session(u), mds_user=u))
            return self._html(200, page_login())
        if path == "/logout":
            return self._redirect(f"{BASE}/login", self._cookie(None, clear_mds=True))
        if path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")

        user = self._user()
        if not user:
            return self._redirect(f"{BASE}/login")
        if path != "/":
            return self._send(404, b"not found", "text/plain; charset=utf-8")

        period = one("period", "mtd")
        if period not in ("mtd", "7d", "30d", "lastmonth"):
            period = "mtd"
        try:
            data = load_data()
            view = build_view(user, data, period, one("store"))
        except RuntimeError as exc:
            empty = {"period": period, "period_label": "", "since": "", "until": "", "allowed": [],
                     "selected": "", "active": [], "stores": {}, "per_day": [], "per_hour": [],
                     "store_rows": [], "stale": [], "stale_total": 0,
                     "kpi": {"total": 0, "on_time": 0, "late": 0, "cross": 0, "compliance": 0.0,
                             "coverage": 0.0, "areas": 0, "scanned_areas": 0, "people": 0, "per_day_avg": 0.0}}
            return self._html(503, render_dashboard(empty, user, embed, f"Data tidak bisa dimuat: {exc}"))
        return self._html(200, render_dashboard(view, user, embed, theme=(self._cookies().get("ph_theme") or "")))

    def do_POST(self) -> None:  # noqa: N802
        raw = urllib.parse.urlsplit(self.path).path
        if BASE and raw.startswith(BASE):
            raw = raw[len(BASE):] or "/"
        if raw not in ("/login", "/change-password"):
            return self._send(404, b"not found", "text/plain; charset=utf-8")
        try:
            length = min(int(self.headers.get("Content-Length") or 0), MAX_BODY)
        except ValueError:
            length = 0
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace") if length else "")

        if raw == "/change-password":
            cur = (form.get("current") or [""])[0]
            nw = (form.get("new") or [""])[0].strip()
            cf = (form.get("confirm") or [""])[0].strip()
            nik = (form.get("nik") or [""])[0].strip()
            err = ""
            if len(nw) < 6 or len(nw) > 64:
                err = "Password harus 6-64 karakter."
            elif nw not in (cf,):
                err = "Konfirmasi password tidak sama."
            elif nw in ("1234",):
                err = "Password baru tidak boleh PIN default."
            elif not check_current_password(nik, cur):
                err = "Password saat ini salah."
            elif not sb_set_password(nik, nw):
                err = "Gagal menyimpan ke cloud."
            if err:
                return self._html(400, CHANGE_PW_PAGE.replace("__BASE__", BASE).replace("__ERR__", err))
            u = self._user()
            if u:
                return self._redirect(BASE + "/", self._cookie(
                    sign_session(dict(u, must_change=False)), mds_user=dict(u, must_change=False)))
            return self._redirect(BASE + "/login")
        nik = (form.get("nik") or [""])[0]
        pin = (form.get("pin") or [""])[0]
        try:
            user, err = verify_pin(nik, pin)
        except RuntimeError as exc:
            return self._html(503, page_login(f"Master data tidak terjangkau: {exc}"))
        if not user:
            return self._html(429 if "Terlalu banyak" in err else 401, page_login(err))
        if pin in ("1234",):
            # FEAT-AUTH-SHA256: wajib ganti PIN default (halaman mandiri)
            # FEAT-025: PIN default tidak boleh mewarisi kuki bersama
            return self._redirect(BASE + "/change-password", self._mds_clear())
        return self._redirect(f"{BASE}/", self._cookie(sign_session(user), mds_user=user))

    def log_message(self, fmt: str, *args) -> None:
        path = urllib.parse.urlsplit(self.path).path if hasattr(self, "path") else "-"
        print(f'{self.address_string()} {self.command} {path} {args[1] if len(args) > 1 else ""}'.strip(), flush=True)


class Server(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True


def main() -> int:
    if not (SB_URL and SB_KEY):
        print("WARN: LOC_SB_URL / LOC_SB_KEY kosong", flush=True)
    try:
        srv = Server((HOST, PORT), Handler)
    except OSError as exc:
        print(f"FATAL: tidak bisa bind {HOST}:{PORT} — {exc}", flush=True)
        return 1
    print(f"loc-tracker listening on http://{HOST}:{PORT}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
