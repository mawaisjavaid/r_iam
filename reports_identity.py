#!/var/ossec/framework/python/bin/python3
# -*- coding: utf-8 -*-
"""
Athena SOC - Identity Report
--------------------------------------
Same design as reports_office365.py and reports_gworkspace.py: key metrics with a period comparison, an executive
summary, a trend chart, exception-focused sections, a collection-health card and prioritized recommendations.

One report per client, built only from the sign-in systems that client actually has data for: Office 365 / Entra ID,
Google Workspace, AWS (IAM) and Google Cloud. It lists three things:
  - administrator-level access granted   (Critical)
  - permission changes                   (High)
  - new users                            (High)
It reads the alerts that already exist in the indexer (wazuh-alerts-*, by system and event name), so it depends on no
new rule and changes no existing rule, alert or report. Severity is decided here.

Source states, decided on every run from the indexer (nothing is configured per client):
  not in use  no events from the system in the look-back period      -> left out, never mentioned
  active      events arriving within the freshness limit              -> section (or "no identity changes")
  stale       data exists but the newest event is past the limit      -> section with a collection-problem note
  no system active or stale                                           -> no report is generated or sent

Usage:
  python3 reports_identity.py daily
  python3 reports_identity.py weekly
  python3 reports_identity.py monthly
  python3 reports_identity.py custom 2026-11-01T00:00:00Z 2026-11-17T23:59:59Z

Test without email:
  REPORT_IDENTITY_SEND_EMAIL=false REPORT_IDENTITY_SAVE_OUTPUT=true \
    python3 reports_identity.py daily
"""
import base64
import html
import json
import os
import re
import smtplib
import ssl
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr

try:
    from dotenv import load_dotenv
except ImportError:  # python-dotenv is optional; plain environment variables still work
    def load_dotenv(*_args, **_kwargs):
        return False

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
load_dotenv(os.path.join(SCRIPT_DIR, ".env"))
load_dotenv()

# -----------------------------------------------------------------------------
# Configuration (no default credentials)
# -----------------------------------------------------------------------------
def _bool(name, default):
    return os.getenv(name, default).strip().lower() == "true"

ATHENA_NAME = os.getenv("ATHENA_NAME", "Athena SOC")
TENANT_NAME = os.getenv("TENANT_NAME", "Client")

REPORT_IDENTITY_ENABLED = _bool("REPORT_IDENTITY_ENABLED", "true")
REPORT_IDENTITY_SEND_EMAIL = _bool("REPORT_IDENTITY_SEND_EMAIL", "true")
REPORT_IDENTITY_SAVE_OUTPUT = _bool("REPORT_IDENTITY_SAVE_OUTPUT", "false")
REPORT_OUTPUT_DIR = os.getenv("REPORT_OUTPUT_DIR", os.path.join(SCRIPT_DIR, "generated_reports"))
REPORT_VERSION = "IDENTITY-2026.11.27-v1"

ES_HOST = os.getenv("ES_HOST", "https://localhost:9200").rstrip("/")
ES_USERNAME = os.getenv("ES_USERNAME", "admin")
ES_PASSWORD = os.getenv("ES_PASSWORD", "")
ES_VERIFY_TLS = _bool("ES_VERIFY_TLS", "false")
ES_INDEX = os.getenv("ES_INDEX", "wazuh-alerts-*")

SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USE_TLS = _bool("SMTP_USE_TLS", "true")
SMTP_USE_SSL = _bool("SMTP_USE_SSL", "false")
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", SMTP_USERNAME)
SMTP_RECIPIENT = [v.strip() for v in os.getenv("SMTP_RECIPIENT", "").split(",") if v.strip()]

IDENTITY_SOURCES = os.getenv("IDENTITY_SOURCES", "auto").strip().lower()      # "auto" or a list such as "aws,office365"
IDENTITY_LOOKBACK_DAYS = max(1, int(os.getenv("IDENTITY_LOOKBACK_DAYS", "30")))
IDENTITY_STALE_HOURS = max(1, int(os.getenv("IDENTITY_STALE_HOURS", "24")))
IDENTITY_MAX_ROWS = max(10, int(os.getenv("IDENTITY_MAX_ROWS", "2000")))
MAX_DETAIL_ROWS = max(1, int(os.getenv("IDENTITY_MAX_DETAIL_ROWS", "10")))
TREND_DAYS = {"daily": 7, "weekly": 7, "monthly": 30}

LOG_FILE = os.path.join(SCRIPT_DIR, "logs", "identity_reporting.log")


def log(message):
    now = time.strftime("%a %b %d %H:%M:%S %Z %Y")
    line = f"{now}: {message}\n"
    print(line, end="")
    try:
        os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
        with open(LOG_FILE, "a", encoding="utf-8") as handle:
            handle.write(line)
    except Exception:
        pass


class ReportConfigurationError(RuntimeError):
    pass


class ReportDataError(RuntimeError):
    pass


METRICS = [
    ("critical", "Admin-Level Grants", "#991b1b", "Administrator-level access granted"),
    ("new_users", "New Users", "#d97706", "New accounts created"),
    ("permission", "Permission Changes", "#0d47a1", "Permissions or roles granted, changed or removed"),
]

# -----------------------------------------------------------------------------
# Helpers copied from the other Athena reports so the layout is identical
# -----------------------------------------------------------------------------
_ISO = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$")


def parse_datetime(value):
    """ISO-8601 as written by Wazuh ('2026-11-17T11:15:20.799+0000') and by Microsoft ('2026-11-17T11:08:54', UTC, no zone).
    Python 3.10's fromisoformat reads neither the '+0000' offset nor odd fraction lengths, so the text is normalised first."""
    if not value:
        return None
    match = _ISO.match(str(value).strip())
    if not match:
        return None
    day, clock, fraction, zone = match.groups()
    zone = "+00:00" if zone in (None, "", "Z") else (zone if ":" in zone else zone[:3] + ":" + zone[3:])
    try:
        return datetime.fromisoformat(f"{day}T{clock}.{((fraction or '0') + '000000')[:6]}{zone}")
    except ValueError:
        return None

def parse_datetime(value):
    """ISO-8601 as written by Wazuh ('2026-11-17T11:15:20.799+0000') and by Microsoft ('2026-11-17T11:08:54', UTC, no zone).
    Python 3.10's fromisoformat reads neither the '+0000' offset nor odd fraction lengths, so the text is normalised first."""
    if not value:
        return None
    match = _ISO.match(str(value).strip())
    if not match:
        return None
    day, clock, fraction, zone = match.groups()
    zone = "+00:00" if zone in (None, "", "Z") else (zone if ":" in zone else zone[:3] + ":" + zone[3:])
    try:
        return datetime.fromisoformat(f"{day}T{clock}.{((fraction or '0') + '000000')[:6]}{zone}")
    except ValueError:
        return None


def format_timestamp(value):
    parsed = parse_datetime(value)
    if not parsed:
        return "N/A"
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def fmt_num(value):
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return str(value)


def esc(value):
    return html.escape(str(value if value is not None else ""))


def metric_tile(label, value, colour, sub_html, href=""):
    inner = f"""
      <table width="100%" cellpadding="0" cellspacing="0" style="background:#fff;border:1px solid #e2e8f0;border-top:4px solid {colour};border-radius:8px;">
        <tr><td style="padding:12px 10px;text-align:center;">
          <div style="font-size:26px;font-weight:700;color:#0f172a;">{esc(value)}</div>
          <div style="font-size:11px;text-transform:uppercase;color:#64748b;letter-spacing:.4px;margin-top:3px;">{esc(label)}</div>
          <div style="font-size:11px;margin-top:6px;">{sub_html}</div>
        </td></tr>
      </table>"""
    if href:
        inner = f'<a href="{html.escape(href, quote=True)}" style="text-decoration:none;color:inherit;display:block;">{inner}</a>'
    return f'<td style="padding:5px;vertical-align:top;">{inner}</td>'


def section(title, body, accent="#0d47a1"):
    return f"""
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#fff;border:1px solid #e2e8f0;border-radius:8px;margin:14px 0;">
      <tr><td style="padding:14px 18px;border-left:4px solid {accent};">
        <h3 style="margin:0 0 12px 0;color:#0f172a;font-size:16px;">{esc(title)}</h3>
        {body}
      </td></tr>
    </table>"""


def table(headers, rows):
    head = "".join(
        f"<th style='text-align:left;padding:8px;background:#f1f5f9;border-bottom:1px solid #cbd5e1;font-size:12px;'>{esc(h)}</th>"
        for h in headers
    )
    body = "".join(
        "<tr>" + "".join(
            f"<td style='padding:8px;border-bottom:1px solid #e2e8f0;font-size:12px;vertical-align:top;'>{cell}</td>"
            for cell in row
        ) + "</tr>"
        for row in rows
    )
    return f"<table width='100%' cellpadding='0' cellspacing='0' style='border-collapse:collapse;'><tr>{head}</tr>{body}</table>"


def note(text):
    return f"<p style='margin:8px 0 0 0;color:#64748b;font-size:12px;'>{esc(text)}</p>"

_FONT = {
    "0": "01110 10001 10011 10101 11001 10001 01110", "1": "00100 01100 00100 00100 00100 00100 01110",
    "2": "01110 10001 00001 00010 00100 01000 11111", "3": "11110 00001 00001 01110 00001 00001 11110",
    "4": "00010 00110 01010 10010 11111 00010 00010", "5": "11111 10000 11110 00001 00001 10001 01110",
    "6": "00110 01000 10000 11110 10001 10001 01110", "7": "11111 00001 00010 00100 01000 01000 01000",
    "8": "01110 10001 10001 01110 10001 10001 01110", "9": "01110 10001 10001 01111 00001 00010 01100",
    "-": "00000 00000 00000 11111 00000 00000 00000",
}


def _rgb(hex_colour):
    value = hex_colour.lstrip("#")
    return tuple(int(value[i:i + 2], 16) for i in (0, 2, 4))


def _png(width, height, rgb_bytes):
    import struct
    import zlib

    def chunk(tag, data):
        body = tag + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    stride = width * 3
    raw = b"".join(b"\x00" + bytes(rgb_bytes[y * stride:(y + 1) * stride]) for y in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def render_trend_png(trend, width=960, height=300):
    """One line per key metric, one colour per metric, shared y axis, daily points."""
    ss = 2  # supersampling factor for smooth lines
    ts = 2 * ss  # canvas pixels per font pixel (2 real pixels)
    w, h = width * ss, height * ss
    canvas = bytearray(b"\xff" * (w * h * 3))

    def put(x, y, colour):
        if 0 <= x < w and 0 <= y < h:
            i = (y * w + x) * 3
            canvas[i:i + 3] = bytes(colour)

    def disc(cx, cy, radius, colour):
        r2 = radius * radius
        for yy in range(int(cy - radius), int(cy + radius) + 1):
            for xx in range(int(cx - radius), int(cx + radius) + 1):
                if (xx - cx) ** 2 + (yy - cy) ** 2 <= r2:
                    put(xx, yy, colour)

    def text(x, y, value, colour, scale):
        for ch in value:
            rows = _FONT.get(ch)
            if rows:
                for ry, row in enumerate(rows.split()):
                    for rx, bit in enumerate(row):
                        if bit == "1":
                            for dy in range(scale):
                                for dx in range(scale):
                                    put(x + rx * scale + dx, y + ry * scale + dy, colour)
            x += 6 * scale

    days, series = trend["days"], trend["series"]
    n = max(1, len(days))
    left, right, top, bottom = 44 * ss, 14 * ss, 14 * ss, 30 * ss
    plot_w, plot_h = w - left - right, h - top - bottom
    peak = max([1] + [v for values in series.values() for v in values])
    ymax = max(4, -(-peak // 4) * 4)
    grey, axis = _rgb("#cbd5e1"), _rgb("#64748b")

    for k in range(5):  # grid lines and y labels
        y = top + plot_h - int(plot_h * k / 4)
        for x in range(left, w - right):
            put(x, y, grey)
        label = str(ymax * k // 4)
        text(left - 6 * ss - len(label) * 6 * ts + ts, y - 7 * ts // 2, label, axis, ts)
    colw = plot_w / n

    def px(i):
        return left + (i + 0.5) * colw

    def py(v):
        return top + plot_h - plot_h * v / ymax

    step = max(1, int(-(-(34 * 2 * ss) // max(1.0, colw))))  # keep date labels from overlapping
    for i, day in enumerate(days):
        if i % step == 0:
            label = day[5:]
            text(int(px(i) - len(label) * 6 * ts / 2 + ts / 2), h - bottom + 9 * ss, label, axis, ts)

    for key, _label, colour, _desc in METRICS:
        rgb = _rgb(colour)
        values = series.get(key, [0] * n)
        points = [(px(i), py(v)) for i, v in enumerate(values)]
        for (x1, y1), (x2, y2) in zip(points, points[1:]):
            length = max(1, int(((x2 - x1) ** 2 + (y2 - y1) ** 2) ** 0.5))
            for s in range(length * 2 + 1):
                t = s / (length * 2)
                disc(x1 + (x2 - x1) * t, y1 + (y2 - y1) * t, 1.6 * ss, rgb)
        for x, y in points:
            disc(x, y, 3.4 * ss, rgb)
            disc(x, y, 1.5 * ss, (255, 255, 255))

    small = bytearray(width * height * 3)  # average each 2x2 block
    for y in range(height):
        r0 = canvas[(2 * y) * w * 3:(2 * y + 1) * w * 3]
        r1 = canvas[(2 * y + 1) * w * 3:(2 * y + 2) * w * 3]
        base = y * width * 3
        for x in range(width):
            a = x * 6
            for c in range(3):
                small[base + x * 3 + c] = (r0[a + c] + r0[a + 3 + c] + r1[a + c] + r1[a + 3 + c]) // 4
    return _png(width, height, small)


# ----------------------------------------------------------------------------- source registry
# One row per sign-in system: how to find its identity events and how to classify them.
def _last(value):
    return str(value or "").rstrip("/").split("/")[-1]

def _first(*values):
    for v in values:
        if v not in (None, "", []):
            return v
    return ""

def _text(value):
    return value if isinstance(value, str) else json.dumps(value or "")

NEW_USER, PERMISSION = "New user", "Permission change"

# AWS (IAM, CloudTrail)
AWS_NEW = ["CreateUser"]
AWS_PERM = ["AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy",
            "AddUserToGroup", "CreatePolicyVersion", "SetDefaultPolicyVersion", "UpdateAssumeRolePolicy",
            "DetachUserPolicy", "DetachRolePolicy", "DetachGroupPolicy", "DeleteUserPolicy", "DeleteRolePolicy",
            "DeleteGroupPolicy", "RemoveUserFromGroup"]
AWS_ADMIN_ARN = re.compile(r":policy/(AdministratorAccess|IAMFullAccess)$")
AWS_ALLOW = re.compile(r'"Effect"\s*:\s*"Allow"')
AWS_ALL_ACTIONS = re.compile(r'"Action"\s*:\s*(?:"(?:\*|iam:\*)"|\[[^\]]*"(?:\*|iam:\*)"[^\]]*\])')

def aws_classify(src):
    name = get(src, "data.aws.eventName")
    p = lambda k: get(src, "data.aws.requestParameters." + k)
    admin = bool(AWS_ADMIN_ARN.search(str(p("policyArn") or "")))
    doc = _text(p("policyDocument")) if p("policyDocument") else ""
    admin = admin or bool(AWS_ALLOW.search(doc) and AWS_ALL_ACTIONS.search(doc))
    admin = admin or (name == "AddUserToGroup" and "admin" in str(p("groupName") or "").lower())
    return (NEW_USER if name in AWS_NEW else PERMISSION), admin

def aws_row(src):
    p = lambda k: get(src, "data.aws.requestParameters." + k)
    actor = _last(_first(get(src, "data.aws.userIdentity.arn"), get(src, "data.aws.userIdentity.principalId"))) or "unknown"
    what = get(src, "data.aws.eventName")
    detail = _first(_last(p("policyArn")), p("policyName"))
    return actor, _first(p("userName"), p("roleName"), p("groupName")), f"{what} {detail}".strip(), get(src, "data.aws.sourceIPAddress")

# Office 365 / Entra ID
O365_NEW = ["Add user."]
O365_PERM = ["Add member to role.", "Add member to group.", "Add service principal credentials.", "Add-MailboxPermission",
             "AddFolderPermissions", "PermissionLevelAdded", "Remove member from role.", "Remove member from group.",
             "Remove-MailboxPermission", "RemoveFolderPermissions"]
O365_ROLE = re.compile(r"Role\.DisplayName.{0,200}?Admin", re.I)

def o365_classify(src):
    op = get(src, "data.office365.Operation")
    admin = op == "Add member to role." and bool(O365_ROLE.search(_text(get(src, "data.office365.ModifiedProperties"))))
    return (NEW_USER if op in O365_NEW else PERMISSION), admin

def o365_row(src):
    what = str(get(src, "data.office365.Operation") or "").rstrip(".")
    m = re.search(r"Role\.DisplayName.{0,40}?\\?\"([^\"\\]+)", _text(get(src, "data.office365.ModifiedProperties")))
    if m:
        what += f" ({m.group(1)})"
    return (get(src, "data.office365.UserId"), get(src, "data.office365.ObjectId"), what,
            _first(get(src, "data.office365.ClientIP"), get(src, "data.office365.ClientIPAddress")))

# Google Workspace
GWS_NEW = ["CREATE_USER"]
GWS_ADMIN = ["ASSIGN_ROLE", "ADD_PRIVILEGE"]
GWS_PERM = GWS_ADMIN + ["UNASSIGN_ROLE", "REMOVE_PRIVILEGE", "CREATE_ROLE", "DELETE_ROLE", "UPDATE_ROLE"]

def gws_classify(src):
    name = get(src, "data.gws.event_name")
    return (NEW_USER if name in GWS_NEW else PERMISSION), name in GWS_ADMIN

def gws_row(src):
    return (get(src, "data.gws.actor.email"), get(src, "data.gws.target"), get(src, "data.gws.event_name"),
            get(src, "data.gws.ip_address"))

# Google Cloud (Cloud Audit Logs)
GCP_ADMIN = re.compile(r'"action":\s*"ADD"[^}]{0,300}?"role":\s*"(?:roles/owner|roles/[^"/]*[Aa]dmin[^"/]*|organizations/\d+/roles/[^"]*[Aa]dmin[^"]*)"')

def gcp_classify(src):
    method = str(get(src, "data.gcp.protoPayload.methodName") or "")
    admin = bool(GCP_ADMIN.search(_text(get(src, "data.gcp.protoPayload.serviceData.policyDelta"))))
    return (NEW_USER if method.endswith("CreateServiceAccount") else PERMISSION), admin

def gcp_row(src):
    pp = "data.gcp.protoPayload."
    return (get(src, pp + "authenticationInfo.principalEmail"), _last(get(src, pp + "resourceName")),
            _last(str(get(src, pp + "methodName") or "").replace(".", "/")), get(src, pp + "requestMetadata.callerIp"))

SOURCES = [
    {"id": "aws", "label": "AWS (IAM)", "integration": "aws", "row": aws_row, "classify": aws_classify,
     "filters": [{"term": {"data.aws.eventSource": "iam.amazonaws.com"}},
                 {"terms": {"data.aws.eventName": AWS_NEW + AWS_PERM}}],
     "must_not": [{"exists": {"field": "data.aws.errorCode"}}]},
    {"id": "office365", "label": "Office 365 / Entra ID", "integration": "office365", "row": o365_row, "classify": o365_classify,
     "filters": [{"terms": {"data.office365.Operation": O365_NEW + O365_PERM}}], "must_not": []},
    {"id": "gws", "label": "Google Workspace", "integration": "google-workspace", "row": gws_row, "classify": gws_classify,
     "filters": [{"term": {"data.gws.application": "admin"}}, {"terms": {"data.gws.event_name": GWS_NEW + GWS_PERM}}],
     "must_not": []},
    {"id": "gcp", "label": "Google Cloud", "integration": "gcp", "row": gcp_row, "classify": gcp_classify,
     "filters": [{"regexp": {"data.gcp.protoPayload.methodName": ".*(CreateServiceAccount|[sS]etIam(Policy|Permissions)|(Create|Update|Undelete)Role)"}}],
     "must_not": [{"exists": {"field": "data.gcp.protoPayload.status.code"}}]},
]

# -----------------------------------------------------------------------------
# Indexer access
# -----------------------------------------------------------------------------
def get(obj, path):
    cur = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def iso_z(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def es_search(body):
    req = urllib.request.Request(f"{ES_HOST}/{ES_INDEX}/_search", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    token = base64.b64encode(f"{ES_USERNAME}:{ES_PASSWORD}".encode()).decode()
    req.add_header("Authorization", "Basic " + token)
    ctx = None
    if ES_HOST.startswith("https"):
        ctx = ssl.create_default_context()
        if not ES_VERIFY_TLS:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=60, context=ctx) as resp:
            return json.load(resp)
    except Exception as exc:
        raise ReportDataError(f"indexer query failed: {exc}")


search = es_search      # replaceable in tests

# -----------------------------------------------------------------------------
# Discovery and data
# -----------------------------------------------------------------------------
def discover(end):
    """[{source, state, newest}] for every system: 'unused' (left out), 'active' or 'stale'."""
    forced = None if IDENTITY_SOURCES in ("", "auto") else {s.strip() for s in IDENTITY_SOURCES.split(",") if s.strip()}
    out = []
    for src in SOURCES:
        if forced is not None and src["id"] not in forced:
            continue
        body = {"size": 1, "sort": [{"@timestamp": "desc"}], "_source": ["@timestamp"],
                "query": {"bool": {"filter": [{"term": {"data.integration": src["integration"]}},
                          {"range": {"@timestamp": {"gte": iso_z(end - timedelta(days=IDENTITY_LOOKBACK_DAYS)), "lte": iso_z(end)}}}]}}}
        hits = search(body).get("hits", {}).get("hits", [])
        newest = parse_datetime(get(hits[0], "_source.@timestamp")) if hits else None
        if newest is None:
            state = "stale" if forced is not None else "unused"     # configured but silent is a problem; auto means not in use
        elif end - newest > timedelta(hours=IDENTITY_STALE_HOURS):
            state = "stale"
        else:
            state = "active"
        out.append({"source": src, "state": state, "newest": newest})
    return out


def fetch_changes(src, start, end):
    body = {"size": IDENTITY_MAX_ROWS, "sort": [{"@timestamp": "desc"}],
            "query": {"bool": {"filter": [{"term": {"data.integration": src["integration"]}}] + src["filters"]
                                          + [{"range": {"@timestamp": {"gte": iso_z(start), "lte": iso_z(end)}}}],
                               "must_not": src["must_not"]}}}
    rows = []
    for hit in search(body).get("hits", {}).get("hits", []):
        s = hit.get("_source", {})
        when = parse_datetime(s.get("@timestamp"))
        if not when:
            continue
        kind, admin = src["classify"](s)
        actor, target, what, ip = src["row"](s)
        rows.append({"time": when, "system": src["label"], "critical": admin, "kind": kind, "actor": str(actor or "N/A"),
                     "target": str(target or "N/A"), "what": str(what or "N/A"), "ip": str(ip or "")})
    return rows


def count(rows, key):
    if key == "critical":
        return sum(1 for r in rows if r["critical"])
    return sum(1 for r in rows if r["kind"] == (NEW_USER if key == "new_users" else PERMISSION))


def collect_stats(time_from, time_to, report_type):
    start, end = parse_datetime(time_from), parse_datetime(time_to)
    length = end - start
    days_n = TREND_DAYS.get(report_type, min(30, max(7, length.days + 1)))
    fetch_start = min(start - length, end - timedelta(days=days_n))
    sections, all_rows = [], []
    for d in discover(end):
        if d["state"] == "unused":
            continue
        rows = fetch_changes(d["source"], fetch_start, end)
        cur = [r for r in rows if start <= r["time"] <= end]
        sections.append({**d, "rows": cur, "capped": len(rows) >= IDENTITY_MAX_ROWS})
        all_rows += rows
    cur_all = [r for r in all_rows if start <= r["time"] <= end]
    prev_all = [r for r in all_rows if start - length <= r["time"] < start]
    days = [(end.date() - timedelta(days=days_n - 1 - i)).isoformat() for i in range(days_n)]
    series = {k: [0] * days_n for k, _l, _c, _d in METRICS}
    for r in all_rows:
        day = r["time"].astimezone(timezone.utc).date().isoformat()
        if day in days:
            i = days.index(day)
            for k in series:
                series[k][i] += 1 if (r["critical"] if k == "critical" else r["kind"] == (NEW_USER if k == "new_users" else PERMISSION)) else 0
    metrics = {k: count(cur_all, k) for k, _l, _c, _d in METRICS}
    previous = {k: count(prev_all, k) for k, _l, _c, _d in METRICS}
    stale = [s for s in sections if s["state"] == "stale"]
    risk = ("Critical" if metrics["critical"] else "High" if metrics["new_users"] + metrics["permission"]
            else "Medium" if stale else "Low")
    newest = max([s["newest"] for s in sections if s["newest"]], default=None)
    return {"sections": sections, "rows": sorted(cur_all, key=lambda r: r["time"], reverse=True), "metrics": metrics,
            "previous": previous, "trend": {"days": days, "series": series}, "risk": risk, "newest": newest,
            "period": {"from": time_from, "to": time_to}}

# -----------------------------------------------------------------------------
# Rule-based narrative (no LLM: nothing leaves the server)
# -----------------------------------------------------------------------------
def risk_color(risk):
    return {"Critical": "#991b1b", "High": "#dc2626", "Medium": "#d97706", "Low": "#059669"}.get(risk, "#475569")


def platform_status(stats):
    secs = stats["sections"]
    stale = [s for s in secs if s["state"] == "stale"]
    if not secs or len(stale) == len(secs):
        return "Offline", "#dc2626"
    if stale:
        return "Degraded", "#d97706"
    return "Operational", "#059669"


def health_issue_lines(stats):
    out = []
    for s in stats["sections"]:
        if s["state"] == "stale":
            when = format_timestamp(s["newest"]) if s["newest"] else None
            out.append(f"{s['source']['label']}: no recent events" + (f" (newest event {when})." if when else " in the look-back period.")
                       + " Identity changes may be missing until collection is restored.")
    return out


def build_narrative(stats):
    m, n = stats["metrics"], len(stats["sections"])
    total = m["new_users"] + m["permission"]
    systems = f"{n} system{'s' if n != 1 else ''}"
    if total == 0:
        return f"No new users, permission changes or administrator-level grants were recorded across {systems} in this period."
    names, extra = affected_users(stats["rows"])
    who = "; users affected: " + ", ".join(names) + (f" and {extra} more" if extra else "") if names else ""
    return (f"{total} identity change{'s were' if total != 1 else ' was'} recorded across {systems}: {m['new_users']} new user(s) and "
            f"{m['permission']} permission change(s), of which {m['critical']} granted administrator-level access{who}.")


def required_action(row):
    if row["critical"]:
        return "Confirm this grant was approved. If not, revert it and review the actor's recent activity."
    if row["kind"] == NEW_USER:
        return "Verify the account matches an approved request."
    return "Check the change against its change request."


def period_label(report_type, time_from, time_to):
    """Human period for titles and subjects: a day for daily, a date range otherwise."""
    start, end = parse_datetime(time_from), parse_datetime(time_to)
    if report_type == "daily":
        return end.strftime("%b %d, %Y")
    first = start.strftime("%b %d") if start.year == end.year else start.strftime("%b %d, %Y")
    return f"{first} - {end.strftime('%b %d, %Y')}"


def affected_users(rows, limit=12):
    seen = []
    for r in rows:
        if r["target"] not in seen and r["target"] != "N/A":
            seen.append(r["target"])
    return seen[:limit], max(0, len(seen) - limit)


def _groups(stats):
    rows = stats["rows"]
    return [("Critical", [r for r in rows if r["critical"]]),
            ("High", [r for r in rows if not r["critical"] and r["kind"] == PERMISSION]),
            ("High", [r for r in rows if not r["critical"] and r["kind"] == NEW_USER])]


def build_key_findings(stats):
    """One line per change, naming the user (or role) affected and who made the change."""
    out = []
    for severity, rows in _groups(stats):
        for r in rows[:MAX_DETAIL_ROWS]:
            out.append(f"{severity}: {r['what']} for {r['target']} on {r['system']}, done by {r['actor']} ({format_timestamp(r['time'])})")
        if len(rows) > MAX_DETAIL_ROWS:
            out.append(f"{severity}: + {len(rows) - MAX_DETAIL_ROWS} more, see the detail tables below.")
    return out


def build_positive_observations(stats):
    out = []
    if stats["sections"] and stats["metrics"]["critical"] == 0:
        out.append("No administrator-level access was granted in this period.")
    if stats["sections"] and not any(s["state"] == "stale" for s in stats["sections"]):
        out.append("Every identity data source is reporting current data.")
    return out


FIX_ADMIN = {
    "AWS (IAM)": "In IAM, open {t}, review its attached policies and groups and detach the administrator access. Then review {a}'s CloudTrail activity since {w}.",
    "Office 365 / Entra ID": "In Entra ID (Roles and administrators), remove {t} from the role. Then review {a}'s audit and sign-in activity since {w}.",
    "Google Workspace": "In the Admin console (Account > Admin roles), remove the role from {t}. Then review {a}'s admin audit activity since {w}.",
    "Google Cloud": "In IAM & Admin, remove the owner or admin role binding for {t}. Then review {a}'s audit log since {w}.",
}
HARDEN = {
    "AWS (IAM)": "AWS: require MFA for every IAM user, limit AdministratorAccess to a small named group, and prefer IAM Identity Center roles over long-lived IAM users.",
    "Office 365 / Entra ID": "Office 365: require MFA for every administrator role, keep the number of Global Administrators small, and use Privileged Identity Management where licensed.",
    "Google Workspace": "Google Workspace: require 2-Step Verification for all administrators and keep super administrator accounts to a minimum.",
    "Google Cloud": "Google Cloud: avoid the basic Owner and Editor roles, grant narrower roles at the smallest scope, and review service account keys.",
}


def _cap(items, rows_total, shown):
    return items + ([f"{rows_total - shown} more change(s) of this kind: apply the same check to each row in the detail tables."] if rows_total > shown else [])


def build_recommendations(stats):
    """Specific, ordered steps: admin grants first, then new users, permission changes, hardening, platform."""
    crit, perm, new = (rows for _s, rows in _groups(stats))
    steps, cap = [], 5
    steps += _cap([f"Confirm {r['actor']} was authorised to grant {r['target']} administrator-level access ({r['system']}). If not: "
                   + FIX_ADMIN.get(r["system"], "remove the access and review the actor's activity.").format(
                       t=r["target"], a=r["actor"], w=format_timestamp(r["time"])) for r in crit[:cap]], len(crit), cap)
    steps += _cap([f"Verify {r['target']} ({r['system']}, created by {r['actor']}) against an approved request. If there is none, disable the account and review {r['actor']}'s activity; otherwise confirm MFA is enforced for it."
                   for r in new[:cap]], len(new), cap)
    steps += _cap([f"Check the change to {r['target']} ({r['system']}, {r['what']}, by {r['actor']}) against its change request; revert it if it was not approved."
                   for r in perm[:cap]], len(perm), cap)
    touched = {r["system"] for r in stats["rows"] if r["critical"] or r["kind"] == NEW_USER}
    steps += [HARDEN[s["source"]["label"]] for s in stats["sections"] if s["source"]["label"] in touched and s["source"]["label"] in HARDEN]
    steps += build_platform_recommendations(stats)
    return steps


def build_platform_recommendations(stats):
    return [f"Restore log collection for {s['source']['label']}: no recent events are arriving, so changes there may be missing from this report."
            for s in stats["sections"] if s["state"] == "stale"]


def platform_facts(stats):
    facts = []
    for s in stats["sections"]:
        last = format_timestamp(s["newest"]) if s["newest"] else "no events"
        facts.append(f"{s['source']['label']}: {'collection problem' if s['state'] == 'stale' else 'active'}, newest event {last}")
    return facts

# -----------------------------------------------------------------------------
# HTML (same layout and colours as the other Athena reports)
# -----------------------------------------------------------------------------
def delta_html(current, previous):
    change = current - previous
    if change == 0:
        return "<span style='color:#64748b;'>&#9644; no change</span>"
    colour = "#dc2626" if change > 0 else "#059669"
    return f"<span style='color:{colour};'>{'&#9650;' if change > 0 else '&#9660;'} {abs(change):,}</span>"


def build_key_metrics_html(stats):
    tiles = []
    for key, label, colour, _desc in METRICS:
        sub = delta_html(stats["metrics"][key], stats["previous"][key]) + " <span style='color:#94a3b8;'>vs previous period</span>"
        tiles.append(metric_tile(label, fmt_num(stats["metrics"][key]), colour, sub))
    status, status_colour = platform_status(stats)
    last = format_timestamp(stats["newest"]) if stats["newest"] else "no events"
    tiles.append(metric_tile("Platform Status", status, status_colour,
                             f"<span style='color:#64748b;'>newest event {esc(last)}</span>"))
    width = 100 // len(tiles)
    cells = "".join(t.replace("<td style=", f'<td width="{width}%" style=', 1) for t in tiles)
    return f'<table width="100%" cellpadding="0" cellspacing="0"><tr>{cells}</tr></table>'


def build_exec_summary_html(stats):
    risk = stats["risk"]
    status, status_colour = platform_status(stats)
    findings = build_key_findings(stats)
    positives = build_positive_observations(stats)
    recs = build_recommendations(stats)

    def bullets(items, ordered=False):
        tag = "ol" if ordered else "ul"
        return f"<{tag} style='margin:0;padding-left:20px;'>" + "".join(f"<li style='margin:5px 0;'>{esc(i)}</li>" for i in items) + f"</{tag}>"

    def box(title, body, bg, edge, head):
        return (f"<div style='background:{bg};border-left:4px solid {edge};padding:11px 13px;border-radius:6px;margin-top:12px;'>"
                f"<div style='font-weight:700;color:{head};margin-bottom:5px;'>{esc(title)}</div>{body}</div>")

    findings_html = ("<div style='margin-top:12px;font-weight:700;'>Key Findings: who was affected</div>" + bullets(findings)) if findings else ""
    scope = "".join(
        f"<span style='display:inline-block;background:{'#fef2f2' if s['state'] == 'stale' else '#ecfdf5'};color:{'#991b1b' if s['state'] == 'stale' else '#065f46'};"
        f"border:1px solid {'#fecaca' if s['state'] == 'stale' else '#a7f3d0'};padding:3px 9px;border-radius:12px;font-size:12px;font-weight:600;margin:2px 6px 2px 0;'>"
        f"{esc(s['source']['label'])} &middot; {'collection problem' if s['state'] == 'stale' else 'active'}</span>" for s in stats["sections"])
    return f"""
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#fff;border:1px solid #cbd5e1;border-radius:8px;margin:12px 0;">
      <tr><td style="padding:15px 18px;color:#1e293b;font-size:14px;line-height:1.5;border-left:4px solid {risk_color(risk)};">
        <div style="font-weight:700;font-size:16px;margin-bottom:9px;">Executive Summary &mdash; Identity and Privilege Changes</div>
        <div style="margin-bottom:10px;">
          <span style="display:inline-block;background:{risk_color(risk)};color:#fff;padding:5px 10px;border-radius:14px;font-size:12px;font-weight:700;margin-right:6px;">
            Overall Risk: {esc(risk)}</span>
          <span style="display:inline-block;background:{status_colour};color:#fff;padding:5px 10px;border-radius:14px;font-size:12px;font-weight:700;">
            Platform: {esc(status)}</span>
        </div>
        <div style="margin-bottom:8px;"><b>Systems in scope:</b> {scope}</div>
        <div>{esc(build_narrative(stats))}</div>
        {findings_html}
        {box('Positive Observations', bullets(positives) if positives else 'No positive observation is available for this period.', '#ecfdf5', '#059669', '#065f46')}
        {box('Recommendations', bullets(recs, True) if recs else 'No action is required for this period.', '#fff7ed', '#d97706', '#92400e')}
      </td></tr>
    </table>"""


def build_trend_html(stats, chart_src):
    days = stats["trend"]["days"]
    legend = "".join(
        f"<span style='display:inline-block;margin:2px 14px 2px 0;font-size:12px;color:#334155;'>"
        f"<span style='display:inline-block;width:12px;height:12px;background:{colour};border-radius:2px;vertical-align:-2px;margin-right:5px;'></span>{esc(label)}</span>"
        for _key, label, colour, _desc in METRICS)
    body = (f"<div style='margin-bottom:8px;'>{legend}</div>"
            f"<img src=\"{chart_src}\" width=\"960\" alt=\"Daily trend of identity changes\" style=\"width:100%;max-width:960px;height:auto;border:0;display:block;\">"
            f"<p style='margin:8px 0 0 0;color:#64748b;font-size:12px;'>Daily values, {esc(days[0][5:])} to {esc(days[-1][5:])} (UTC), by the time each change was recorded.</p>")
    return section("Trend of Key Metrics", body, "#0d47a1")


def build_change_table(rows):
    out = []
    for r in rows[:MAX_DETAIL_ROWS]:
        out.append([esc(format_timestamp(r["time"])), esc(r["system"]), f"<b>{esc(r['what'])}</b>", esc(r["target"]),
                    esc(r["actor"]) + (f"<div style='color:#64748b;'>{esc(r['ip'])}</div>" if r["ip"] else ""), esc(required_action(r))])
    more = len(rows) - MAX_DETAIL_ROWS
    return table(["Time", "System", "Change", "Affected", "Done By / Source", "Required Action"], out) + (note(f"+ {more} more change(s) not shown.") if more > 0 else "")


def build_collection_html(stats):
    issues = "".join(f"<li style='margin:4px 0;'>{esc(i)}</li>" for i in health_issue_lines(stats))
    return section("Log Collection Needs Attention", f"<ul style='margin:0;padding-left:20px;'>{issues}</ul>", "#dc2626")


def build_glance_html(stats):
    rows = []
    for s in stats["sections"]:
        last = format_timestamp(s["newest"]) if s["newest"] else "no events"
        rows.append((s["source"]["label"], f"{'Collection problem' if s['state'] == 'stale' else 'Active'}; {len(s['rows'])} change(s) in this period; newest event {last}"))
    cells = "".join(f"<tr><td style='padding:6px 8px;color:#64748b;font-size:12px;width:150px;'>{esc(k)}</td>"
                    f"<td style='padding:6px 8px;font-size:13px;color:#0f172a;'>{esc(v)}</td></tr>" for k, v in rows)
    return section("Activity at a Glance", f"<table width='100%' cellpadding='0' cellspacing='0'>{cells}</table>"
                   + note("Only systems with identity data for this client are shown. Passwords, keys and policy contents are never included."), "#475569")


def build_html_report(report_type, time_from, time_to, stats, chart_src=""):
    from_date = parse_datetime(time_from).strftime("%B %d, %Y %H:%M UTC")
    to_date = parse_datetime(time_to).strftime("%B %d, %Y %H:%M UTC")
    rows = stats["rows"]
    crit = [r for r in rows if r["critical"]]
    perm = [r for r in rows if not r["critical"] and r["kind"] == PERMISSION]
    new = [r for r in rows if r["kind"] == NEW_USER]
    sections = []
    if crit:
        sections.append(section("Critical: Administrator-Level Access Granted", build_change_table(crit), "#991b1b"))
    if perm:
        sections.append(section("High: Permission Changes", build_change_table(perm), "#dc2626"))
    if new:
        sections.append(section("High: New Users", build_change_table(new), "#d97706"))
    top = ""
    if not rows:
        top = """
        <table width="100%" cellpadding="0" cellspacing="0" style="background:#ecfdf5;border:1px solid #a7f3d0;border-radius:8px;margin:14px 0;">
          <tr><td style="padding:15px 18px;color:#065f46;font-size:14px;font-weight:700;">
            No new users, permission changes or administrator-level grants were recorded in this reporting period.
          </td></tr>
        </table>"""
    has_stale = any(s["state"] == "stale" for s in stats["sections"])
    return f"""<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>
<body style="margin:0;padding:0;background:#f8fafc;font-family:Arial,sans-serif;color:#334155;">
  <table width="100%" cellpadding="0" cellspacing="0"><tr><td align="center">
    <table width="100%" cellpadding="0" cellspacing="0" style="max-width:1100px;background:#f8fafc;">
      <tr><td style="background:#0d47a1;color:#fff;padding:16px 22px;">
        <div style="font-size:20px;font-weight:700;">{esc(ATHENA_NAME)} &mdash; {esc(report_type.title())} Identity Report: {esc(period_label(report_type, time_from, time_to))}</div>
        <div style="font-size:12px;margin-top:5px;">Tenant: {esc(TENANT_NAME)} &nbsp;|&nbsp; {esc(report_type.title())} &nbsp;|&nbsp; Overall Risk: {esc(stats['risk'])}</div>
        <div style="font-size:12px;margin-top:4px;">{esc(from_date)} &mdash; {esc(to_date)}</div>
      </td></tr>
      <tr><td style="padding:16px 20px;">
        {build_key_metrics_html(stats)}
        {build_exec_summary_html(stats)}
        {build_trend_html(stats, chart_src) if chart_src else ''}
        {top}
        {''.join(sections)}
        {build_collection_html(stats) if has_stale else ''}
        {build_glance_html(stats)}
      </td></tr>
    </table>
  </td></tr></table>
</body>
</html>"""


def build_plain_report(report_type, time_from, time_to, stats):
    status, _ = platform_status(stats)
    lines = [f"{ATHENA_NAME} - {report_type.upper()} IDENTITY REPORT: {period_label(report_type, time_from, time_to)}", f"Tenant: {TENANT_NAME}",
             f"Period: {time_from} to {time_to}", f"Overall Risk: {stats['risk']}", "", "KEY METRICS (vs previous period)"]
    for key, label, _c, _d in METRICS:
        change = stats["metrics"][key] - stats["previous"][key]
        lines.append(f"- {label}: {stats['metrics'][key]:,} ({'+' if change > 0 else ''}{change:,})")
    lines.append(f"- Platform Status: {status}")
    lines.extend(["", "EXECUTIVE SUMMARY - IDENTITY AND PRIVILEGE CHANGES", build_narrative(stats)])
    lines.append("Systems in scope: " + "; ".join(f"{s['source']['label']} ({'collection problem' if s['state'] == 'stale' else 'active'})" for s in stats["sections"]))
    findings = build_key_findings(stats)
    if findings:
        lines.append("Key findings (who was affected):")
        lines.extend(f"- {item}" for item in findings)
    positives = build_positive_observations(stats)
    if positives:
        lines.append("Positive observations:")
        lines.extend(f"- {item}" for item in positives)
    lines.append("Recommendations:")
    recs = build_recommendations(stats)
    lines.extend(f"{i}. {item}" for i, item in enumerate(recs, 1)) if recs else lines.append("- No action is required for this period.")
    trend = stats["trend"]
    lines.extend(["", f"TREND (daily, {trend['days'][0]} to {trend['days'][-1]})", "Date: " + " ".join(d[5:] for d in trend["days"])])
    for key, label, _c, _d in METRICS:
        lines.append(f"{label}: " + " ".join(str(v) for v in trend["series"][key]))
    for title, rows in (("CRITICAL: ADMINISTRATOR-LEVEL ACCESS GRANTED", [r for r in stats["rows"] if r["critical"]]),
                        ("HIGH: PERMISSION CHANGES", [r for r in stats["rows"] if not r["critical"] and r["kind"] == PERMISSION]),
                        ("HIGH: NEW USERS", [r for r in stats["rows"] if r["kind"] == NEW_USER])):
        if rows:
            lines.extend(["", title])
            for r in rows[:MAX_DETAIL_ROWS]:
                lines.append(f"- {format_timestamp(r['time'])} | {r['system']} | {r['what']} | affected {r['target']} | by {r['actor']}"
                             f"{' / ' + r['ip'] if r['ip'] else ''} | Action: {required_action(r)}")
    if any(s["state"] == "stale" for s in stats["sections"]):
        lines.extend(["", "LOG COLLECTION"])
        lines.extend(f"- {line}" for line in health_issue_lines(stats))
    lines.extend(["", "ACTIVITY AT A GLANCE"])
    for s in stats["sections"]:
        lines.append(f"- {s['source']['label']}: {'collection problem' if s['state'] == 'stale' else 'active'}, {len(s['rows'])} change(s)")
    lines.extend(["", f"Report version: {REPORT_VERSION}"])
    return "\n".join(lines)

# -----------------------------------------------------------------------------
# Output, delivery, entry point
# -----------------------------------------------------------------------------
def save_report_files(report_type, time_from, html_body, plain_body, chart_png=b""):
    os.makedirs(REPORT_OUTPUT_DIR, exist_ok=True)
    date_label = parse_datetime(time_from).strftime("%Y%m%d")
    base = os.path.join(REPORT_OUTPUT_DIR, f"identity_{report_type}_{date_label}")
    with open(f"{base}.html", "w", encoding="utf-8") as handle:
        handle.write(html_body)
    with open(f"{base}.txt", "w", encoding="utf-8") as handle:
        handle.write(plain_body)
    if chart_png:
        with open(f"{base}_trend.png", "wb") as handle:
            handle.write(chart_png)
    log(f"Saved identity report files: {base}.html, {base}.txt")


def send_email(recipients, subject, plain_body, html_body, chart_png=b""):
    try:
        if not recipients:
            raise RuntimeError("SMTP_RECIPIENT is not configured")
        if not SMTP_USERNAME or not SMTP_PASSWORD:
            raise RuntimeError("SMTP_USERNAME or SMTP_PASSWORD is not configured")
        message = EmailMessage()
        message["Subject"] = subject
        message["To"] = ", ".join(recipients)
        message["From"] = formataddr((f"{ATHENA_NAME} Reports", SMTP_FROM))
        message.set_content(plain_body)
        message.add_alternative(html_body, subtype="html")
        if chart_png:
            message.get_payload()[1].add_related(chart_png, "image", "png", cid="<trend>")
        server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=30) if SMTP_USE_SSL else smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30)
        server.ehlo()
        if SMTP_USE_TLS and not SMTP_USE_SSL:
            server.starttls()
            server.ehlo()
        server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.send_message(message)
        server.quit()
        log(f"Identity report sent successfully to {recipients}")
        return True
    except Exception as exc:
        log(f"Error sending identity report email: {exc}")
        return False


def generate_report(report_type, time_from, time_to, recipients):
    log(f"Generating {report_type} identity report from {time_from} to {time_to}")
    stats = collect_stats(time_from, time_to, report_type)
    if not stats["sections"]:
        log("No identity system has data for this client in the look-back period: nothing to report, no email sent")
        return True
    for s in stats["sections"]:
        log(f"{s['source']['label']}: {s['state']}, {len(s['rows'])} change(s) in this period")
        if s["capped"]:
            log(f"{s['source']['label']}: result capped at {IDENTITY_MAX_ROWS} events")
    chart_png = render_trend_png(stats["trend"])
    data_uri = "data:image/png;base64," + base64.b64encode(chart_png).decode("ascii")
    html_file = build_html_report(report_type, time_from, time_to, stats, data_uri)
    html_mail = build_html_report(report_type, time_from, time_to, stats, "cid:trend")
    plain_body = build_plain_report(report_type, time_from, time_to, stats)
    subject = f"[{TENANT_NAME}] Athena SOC {report_type.title()} Identity Report - {period_label(report_type, time_from, time_to)}"
    delivered, saved = False, False
    if REPORT_IDENTITY_SEND_EMAIL:
        delivered = send_email(recipients, subject, plain_body, html_mail, chart_png)
        if not delivered:
            log("Email delivery failed; saving a local copy of the generated identity report")
            save_report_files(report_type, time_from, html_file, plain_body, chart_png)
            saved = True
    else:
        log("REPORT_IDENTITY_SEND_EMAIL=false; email delivery skipped")
    if REPORT_IDENTITY_SAVE_OUTPUT and not saved:
        save_report_files(report_type, time_from, html_file, plain_body, chart_png)
    return delivered if REPORT_IDENTITY_SEND_EMAIL else True


def resolve_period(args):
    if len(args) < 2:
        raise ValueError("Usage: reports_identity.py <daily|weekly|monthly|custom> [start_time] [end_time]")
    report_type = args[1].lower()
    now = datetime.now(timezone.utc)
    spans = {"daily": 1, "weekly": 7, "monthly": 30}
    if report_type in spans:
        return (report_type, (now - timedelta(days=spans[report_type])).isoformat().replace("+00:00", "Z"),
                now.isoformat().replace("+00:00", "Z"))
    if report_type == "custom":
        if len(args) < 4:
            raise ValueError("Custom report requires: reports_identity.py custom <start_time> <end_time>")
        start, end = parse_datetime(args[2]), parse_datetime(args[3])
        if not start or not end:
            raise ValueError("Custom start_time and end_time must be valid ISO-8601 timestamps")
        if start >= end:
            raise ValueError("Custom start_time must be earlier than end_time")
        return report_type, args[2], args[3]
    raise ValueError(f"Unknown report type: {report_type}")


def validate_runtime_configuration(recipients):
    if search is es_search and not ES_PASSWORD:
        raise ReportConfigurationError("ES_PASSWORD is not set")
    if not REPORT_IDENTITY_SEND_EMAIL:
        return
    missing = [name for name, ok in (("SMTP_RECIPIENT", recipients), ("SMTP_USERNAME", SMTP_USERNAME), ("SMTP_PASSWORD", SMTP_PASSWORD)) if not ok]
    if missing:
        raise ReportConfigurationError("Missing required email configuration: " + ", ".join(missing))


def main(args):
    if not REPORT_IDENTITY_ENABLED:
        log("REPORT_IDENTITY_ENABLED=false; skipping identity report")
        return 0
    try:
        report_type, time_from, time_to = resolve_period(args)
        validate_runtime_configuration(SMTP_RECIPIENT)
        log(f"Identity report version: {REPORT_VERSION}")
        success = generate_report(report_type, time_from, time_to, SMTP_RECIPIENT)
    except (ReportConfigurationError, ReportDataError, ValueError) as exc:
        log(f"Identity report aborted: {exc}")
        return 1
    if not success:
        log("Identity report generation or delivery did not complete successfully")
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception as exc:
        log(f"Unhandled exception: {exc}")
        sys.exit(1)
