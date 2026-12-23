"""Generate docs/architecture.svg: the agentdrift architecture, drawn in the app's own look.

    python docs/make_architecture.py            # rewrites docs/architecture.svg
"""
import sys
from xml.sax.saxutils import escape

OUT = sys.argv[1] if len(sys.argv) > 1 else str(__import__("pathlib").Path(__file__).with_name("architecture.svg"))
W, H = 1440, 900
FONT = "Segoe UI, Inter, system-ui, -apple-system, Helvetica, Arial, sans-serif"
MONO = "Cascadia Code, JetBrains Mono, Consolas, ui-monospace, monospace"
MINT, LAV, INDIGO = "#52e0b1", "#a5a0ff", "#6d63ff"
INK, SUB, FAINT = "#ffffff", "#c9c6f0", "#8f8bc4"
SEV = {"critical": "#eb6263", "high": "#f18a59", "medium": "#fbb315", "low": "#338ced"}
ICONS = {
    "terminal": ["m4 17 6-6-6-6", "M12 19h8"],
    "layers": ["m12 2-10 5 10 5 10-5-10-5z", "m2 17 10 5 10-5", "m2 12 10 5 10-5"],
    "scan": ["M3 7V5a2 2 0 0 1 2-2h2", "M17 3h2a2 2 0 0 1 2 2v2", "M21 17v2a2 2 0 0 1-2 2h-2", "M7 21H5a2 2 0 0 1-2-2v-2", "M7 12h10"],
    "git": ["M6 3v12", "M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6z", "M6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6z", "M18 9a9 9 0 0 1-9 9"],
    "app": ["M3 4h18v14H3z", "M3 9h18", "M8 21h8"],
    "bell": ["M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9", "M10.3 21a1.94 1.94 0 0 0 3.4 0"],
    "sparkles": ["M12 3l1.9 5.8L20 11l-6.1 2.2L12 19l-1.9-5.8L4 11l6.1-2.2z"],
    "send": ["m22 2-7 20-4-9-9-4z", "M22 2 11 13"],
    "shield": ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z", "m9 12 2 2 4-4"],
    "globe": ["M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0z", "M2 12h20", "M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"],
    "server": ["M3 4h18v6H3z", "M3 14h18v6H3z", "M7 7h.01", "M7 17h.01"],
    "db": ["M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z", "M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6", "M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"],
    "log": ["M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z", "M14 2v6h6", "M8 13h8", "M8 17h5"],
    "ci": ["M12 2v4", "M12 18v4", "m4.9 4.9 2.8 2.8", "m16.3 16.3 2.8 2.8", "M2 12h4", "M18 12h4", "M12 8a4 4 0 1 1 0 8 4 4 0 0 1 0-8z"],
    "user": ["M20 21a8 8 0 0 0-16 0", "M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0z"],
    "download": ["M12 3v12", "m7 10 5 5 5-5", "M5 21h14"],
    "eye": ["M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z", "M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0z"],
    "chain": ["M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7", "M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"],
}
out = []
add = out.append


def t(x, y, s, size=14, fill=INK, weight=500, anchor="start", family=FONT, spacing=None, opacity=None):
    extra = (f' letter-spacing="{spacing}"' if spacing else "") + (f' opacity="{opacity}"' if opacity else "")
    add(f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" font-weight="{weight}" fill="{fill}" text-anchor="{anchor}"{extra}>{escape(s)}</text>')


def icon(name, x, y, colour, size=36, bg=None):
    add(f'<rect x="{x}" y="{y}" width="{size}" height="{size}" rx="11" fill="{bg or colour}" fill-opacity="{0.16 if not bg else 1}"/>')
    s = size * 0.5 / 24
    add(f'<g transform="translate({x + size * .25} {y + size * .25}) scale({s})" fill="none" stroke="{colour}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
        + "".join(f'<path d="{d}"/>' for d in ICONS[name]) + "</g>")


def card(x, y, w, h, title, lines, ic, colour=LAV, accent=False, dashed=False, mono_first=False):
    stroke = MINT if accent else "#ffffff"
    add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="20" fill="url(#card)" stroke="{stroke}" stroke-opacity="{0.9 if accent else 0.13}"'
        f' stroke-width="{1.6 if accent else 1}"{" stroke-dasharray=\"6 6\"" if dashed else ""}{" filter=\"url(#glow)\"" if accent else ""}/>')
    icon(ic, x + 18, y + 18, colour)
    t(x + 66, y + 34, title, 16, INK, 700)
    for i, line in enumerate(lines):
        t(x + 66, y + 56 + i * 19, line, 12.5, SUB if i == 0 else FAINT, 500, family=MONO if (mono_first and i == 0) else FONT)


def chip(x, y, label, w=None, colour=LAV):
    w = w or 14 + len(label) * 7.0
    add(f'<rect x="{x}" y="{y}" width="{w}" height="24" rx="12" fill="{colour}" fill-opacity=".12" stroke="{colour}" stroke-opacity=".28"/>')
    t(x + w / 2, y + 16.5, label, 11.5, INK, 600, "middle")
    return w


def path(d, colour=MINT, dashed=False, arrow=True, width=2):
    marker = f' marker-end="url(#arrow-{"mint" if colour == MINT else "lav" if colour == LAV else "faint"})"' if arrow else ""
    add(f'<path d="{d}" fill="none" stroke="{colour}" stroke-width="{width}" stroke-linecap="round" stroke-linejoin="round"'
        f'{" stroke-dasharray=\"5 7\"" if dashed else ""}{marker} opacity=".95"/>')


def label(x, y, s, colour=SUB, anchor="middle"):
    w = 12 + len(s) * 6.4
    bx = x - w / 2 if anchor == "middle" else x - 6
    add(f'<rect x="{bx}" y="{y - 14}" width="{w}" height="21" rx="10.5" fill="#100d33" stroke="#ffffff" stroke-opacity=".1"/>')
    t(bx + w / 2, y + 0.5, s, 11.5, colour, 600, "middle")


def panel(x, y, w, h, title, kicker, colour):
    add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="30" fill="#ffffff" fill-opacity=".035" stroke="#ffffff" stroke-opacity=".12"/>')
    add(f'<circle cx="{x + 28}" cy="{y + 30}" r="5" fill="{colour}"/>')
    t(x + 42, y + 35, title, 15, INK, 700)
    t(x + w - 26, y + 35, kicker, 11, FAINT, 700, "end", spacing="1.4")


add(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" aria-label="agentdrift architecture">')
add("""<defs>
<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#0b0a1f"/><stop offset=".62" stop-color="#17134a"/><stop offset="1" stop-color="#241a6b"/></linearGradient>
<radialGradient id="glowA" cx="85%" cy="0%" r="55%"><stop offset="0" stop-color="#4f46e5" stop-opacity=".55"/><stop offset="1" stop-color="#4f46e5" stop-opacity="0"/></radialGradient>
<radialGradient id="glowB" cx="5%" cy="100%" r="45%"><stop offset="0" stop-color="#52e0b1" stop-opacity=".18"/><stop offset="1" stop-color="#52e0b1" stop-opacity="0"/></radialGradient>
<linearGradient id="card" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffffff" stop-opacity=".09"/><stop offset="1" stop-color="#ffffff" stop-opacity=".035"/></linearGradient>
<linearGradient id="shine" x1="0" x2="1"><stop offset="0" stop-color="#ffffff"/><stop offset=".45" stop-color="#52e0b1"/><stop offset="1" stop-color="#a5a0ff"/></linearGradient>
<filter id="glow" x="-30%" y="-30%" width="160%" height="160%"><feGaussianBlur stdDeviation="10" result="b"/><feColorMatrix in="b" values="0 0 0 0 .32  0 0 0 0 .88  0 0 0 0 .69  0 0 0 .55 0"/><feMerge><feMergeNode/><feMergeNode in="SourceGraphic"/></feMerge></filter>
<marker id="arrow-mint" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M1 1l8 4-8 4z" fill="#52e0b1"/></marker>
<marker id="arrow-lav" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M1 1l8 4-8 4z" fill="#a5a0ff"/></marker>
<marker id="arrow-faint" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M1 1l8 4-8 4z" fill="#8f8bc4"/></marker>
</defs>""")
add(f'<rect width="{W}" height="{H}" rx="36" fill="url(#bg)"/><rect width="{W}" height="{H}" rx="36" fill="url(#glowA)"/><rect width="{W}" height="{H}" rx="36" fill="url(#glowB)"/>')
# faint grid
add('<g stroke="#ffffff" stroke-opacity=".035">' + "".join(f'<path d="M{x} 0V{H}"/>' for x in range(40, W, 40)) + "".join(f'<path d="M0 {y}H{W}"/>' for y in range(40, H, 40)) + "</g>")

# heading
t(48, 66, "agentdrift", 30, "url(#shine)", 800, spacing="-0.6")
t(212, 66, "architecture", 30, INK, 300, spacing="-0.6", opacity=".75")
t(48, 94, "Every change to your AI agents, every decision about it, on a record you can prove.", 14.5, SUB, 500)

# panels
panel(40, 124, 920, 640, "Each developer machine", "LOCAL · 127.0.0.1", MINT)
panel(1000, 124, 400, 200, "Continuous integration", "IN THE REPO", LAV)
panel(1000, 348, 400, 416, "Audit hub", "OPTIONAL · SELF-HOSTED", MINT)

# machine: sources
add('<rect x="72" y="176" width="268" height="200" rx="20" fill="url(#card)" stroke="#ffffff" stroke-opacity=".13"/>')
icon("terminal", 90, 194, LAV)
t(138, 210, "Agent config", 16, INK, 700)
t(138, 231, "tools · prompts · permissions", 12.5, SUB)
cx, cy = 90, 252
for i, name in enumerate(["Claude Code", "Managed Agents", "MCP servers", "GitHub Copilot", "M365 Copilot", "Ollama"]):
    col, row = i % 2, i // 2
    chip(90 + col * 120, cy + row * 34, name, 112)
card(72, 396, 268, 92, "Agent logs", ["runtime denials · opt-in", "secrets redacted"], "log", LAV)

# machine: core
card(400, 214, 240, 130, "Scan & diff", ["collectors → findings", "graded by risk"], "scan", MINT, accent=True)
for x, (sev, colour) in zip([422, 494, 542, 606], SEV.items()):
    add(f'<circle cx="{x}" cy="326" r="5" fill="{colour}"/>')
    t(x + 9, 330, sev, 10.5, FAINT, 600)
card(700, 176, 230, 132, ".agentdrift/", ["approved baseline", "signed decisions", "full history, in git"], "git", MINT, mono_first=False)

# machine: people-facing
card(700, 402, 230, 134, "agentdrift app", ["one app, email sign-in", "landing · review · history", "fleet for owners & admins"], "app", LAV)
card(436, 420, 204, 116, "Desktop agent", ["tray icon · alerts", "never decides"], "bell", MINT)
add('<circle cx="490" cy="440" r="10" fill="#eb6263" stroke="#1d1856" stroke-width="3"/>')
t(490, 444, "3", 11, INK, 800, "middle")
card(700, 604, 230, 104, "Review partner", ["Claude CLI or API key", "drafts the note · optional"], "sparkles", LAV, dashed=True)
card(72, 604, 268, 104, "Fleet worker", ["scheduled reports", "outbox when offline"], "send", LAV)


# CI
card(1028, 176, 344, 120, "agentdrift check", ["GitHub Actions or any CI", "blocks drift nobody approved", "posts the diff for reviewers"], "ci", LAV)

# hub
card(1028, 400, 344, 74, "HTTPS ingress", ["Azure Container Apps · any proxy"], "globe", LAV)
card(1028, 498, 344, 110, "Audit views", ["timeline · decisions · denials", "integrity · admin log", "organisations: owner / admin / user"], "server", LAV)
card(1028, 626, 344, 128, "Audit trail", ["PostgreSQL · append-only", "SHA-256 hash chain over every event"], "chain", MINT, accent=True)
x = 1094
for label_, ic in [("verified", "shield"), ("tamper-evident", "eye")]:
    w = 26 + len(label_) * 7
    add(f'<rect x="{x}" y="718" width="{w}" height="24" rx="12" fill="#52e0b1" fill-opacity=".14" stroke="#52e0b1" stroke-opacity=".45"/>')
    icon(ic, x + 1, 718, MINT, 23)
    t(x + 22 + (w - 22) / 2, 734, label_, 11.5, INK, 700, "middle")
    x += w + 8
def pill(x, y, w, text, ic):
    add(f'<rect x="{x}" y="{y}" width="{w}" height="26" rx="13" fill="#52e0b1" fill-opacity=".14" stroke="#52e0b1" stroke-opacity=".45"/>')
    icon(ic, x + 1, y + 1, MINT, 24)
    t(x + 24 + (w - 24) / 2, y + 17.5, text, 11.5, INK, 700, "middle")
pill(1236, 418, 124, "agent download", "download")
pill(1244, 516, 116, "auditors: read", "eye")

# flows
path("M340 279 H400", MINT)                                   # config -> scan
path("M340 442 H364 Q374 442 374 432 V322 Q374 312 384 312 H400", MINT)   # logs -> scan
path("M640 252 H700", MINT)                                   # scan <-> baseline
path("M700 266 H640", MINT)
label(670, 236, "compare")
path("M640 300 H664 Q674 300 674 310 V448 Q674 458 684 458 H700", MINT)  # scan -> app
path("M538 344 V420", MINT)                                   # scan -> desktop
label(538, 386, "what waits")
path("M640 500 H700", LAV)                                    # desktop -> app
label(670, 552, "click: review")
path("M815 402 V308", LAV, width=2.4)                         # app -> baseline: the decision
add('<rect x="828" y="330" width="138" height="50" rx="14" fill="#100d33" stroke="#a5a0ff" stroke-opacity=".5"/>')
icon("user", 834, 337, LAV, 34)
t(876, 352, "a person", 11.5, INK, 700)
t(876, 369, "approves · rejects", 10.5, SUB, 500)
path("M815 536 V604", LAV, dashed=True)                      # app -> partner
path("M412 344 V646 Q412 656 402 656 H340", MINT)  # scan -> worker
# baseline -> CI
path("M930 220 H978 Q988 220 988 230 V236 Q988 246 998 246 H1028", LAV)
label(980, 202, "git push")
# worker -> ingress
path("M206 708 V742 Q206 752 216 752 H970 Q980 752 980 742 V456 Q980 446 990 446 H1028", MINT)
label(560, 752, "reports · one token per machine")
# app -> ingress (fleet view)
path("M930 430 H1028", LAV)
label(979, 414, "fleet view")
# hub internal
path("M1200 474 V498", MINT)
path("M1200 608 V626", MINT)

# legend + promise
y = 812
add(f'<path d="M48 {y} H84" stroke="{MINT}" stroke-width="2.4" marker-end="url(#arrow-mint)"/>')
t(94, y + 4.5, "data", 12.5, SUB, 600)
add(f'<path d="M150 {y} H186" stroke="{LAV}" stroke-width="2.4" marker-end="url(#arrow-lav)"/>')
t(196, y + 4.5, "a person's action", 12.5, SUB, 600)
add(f'<path d="M320 {y} H356" stroke="{LAV}" stroke-width="2" stroke-dasharray="5 7"/>')
t(366, y + 4.5, "optional", 12.5, SUB, 600)
for x, s in zip([520, 836, 1140], ["Append-only, hash-chained audit trail", "Nothing is ever approved automatically", "Self-hosted · AGPL-3.0"]):
    add(f'<circle cx="{x}" cy="{y}" r="4" fill="{MINT}"/>')
    t(x + 12, y + 4.5, s, 12.5, INK, 600)
add("</svg>")
open(OUT, "w", encoding="utf-8").write("\n".join(out))
print("wrote", OUT)
