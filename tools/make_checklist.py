import sys
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from reportlab.lib.colors import HexColor
from reportlab.lib.utils import simpleSplit

OUT = sys.argv[1]
W, H = letter
INK = HexColor("#12161F"); INK2 = HexColor("#1D2433"); SAND = HexColor("#F3EEE4"); SAND2 = HexColor("#E3DBCB")
COPPER = HexColor("#F08A4B"); COPPERD = HexColor("#A64A14"); CYAN = HexColor("#5CC8DB"); MUTE = HexColor("#454E5E")
M = 40

c = canvas.Canvas(OUT, pagesize=letter)
c.setTitle("Securing Your First AI Agent: One-Page Checklist")
c.setAuthor("Insight CTO")

# page background
c.setFillColor(SAND); c.rect(0, 0, W, H, stroke=0, fill=1)

# header band
HB = 118
c.setFillColor(INK); c.rect(0, H - HB, W, HB, stroke=0, fill=1)
c.setFillColor(COPPER); c.rect(0, H - HB, 10, HB, stroke=0, fill=1)
c.setFillColor(COPPER); c.setFont("Helvetica-Bold", 10)
c.drawString(M, H - 34, "ARIZONA  |  WORKSHOP HANDOUT")
c.setFillColor(SAND); c.setFont("Helvetica-Bold", 26)
c.drawString(M, H - 66, "Securing Your First AI Agent")
c.setFillColor(CYAN); c.setFont("Helvetica", 12)
c.drawString(M, H - 88, "The one-page checklist: run it before any agent goes live.")
c.setFillColor(HexColor("#B4BDCC")); c.setFont("Helvetica", 9.5)
c.drawString(M, H - 106, "Defending Arizona when the attacker is autonomous too")

# fill-in row
y = H - HB - 26
c.setFillColor(MUTE); c.setFont("Helvetica-Bold", 10)
fields = [("Agent", 40, 250), ("Owner", 268, 440), ("Date", 458, 572)]
for label, x0, x1 in fields:
    c.drawString(x0, y, label + ":")
    lw = c.stringWidth(label + ":", "Helvetica-Bold", 10) + 4
    c.setStrokeColor(MUTE); c.setLineWidth(0.6); c.line(x0 + lw, y - 2, x1, y - 2)

# checklist
groups = [
    ("INPUTS", [
        ("Treat everything the agent reads as untrusted",
         "Web pages, tickets, email and files can hide instructions. Data is never instructions."),
        ("Layer your defenses, and assume each one fails",
         "Policy guardrails, a prompt and code firewall, and a sandbox that enforces."),
    ]),
    ("TOOLS", [
        ("Deny by default",
         "Allowlist tools, folders, hosts and programs. Grant exceptions with a named approver."),
        ("Human approval for irreversible actions",
         "Payments, public alerts, deletions and bulk record exports."),
    ]),
    ("IDENTITY", [
        ("One identity per agent",
         "Its own account with scoped, short-lived credentials. Never a staff member's login."),
        ("A named human owner",
         "One person answers for what each agent does."),
    ]),
    ("OVERSIGHT", [
        ("Log every action, and review the trail",
         "Attribute actions to the agent and review the audit log on a schedule."),
        ("A kill switch you have tested",
         "The owner can stop the agent and revoke access in minutes."),
        ("Start read-only",
         "Widen permissions only with evidence from the logs."),
    ]),
    ("VENDORS", [
        ("Ask the six vendor questions",
         "See the box below. Ask for evidence, not assurances."),
    ]),
]

colW = (W - 2 * M - 24) / 2
left = [groups[0], groups[1], groups[2]]
right = [groups[4], groups[3]]

def draw_col(x, ytop, grps, start_n):
    n = start_n
    y = ytop
    for gname, items in grps:
        c.setFillColor(COPPERD); c.setFont("Helvetica-Bold", 9.5)
        c.drawString(x, y, gname)
        c.setStrokeColor(COPPERD); c.setLineWidth(0.8); c.line(x + 62, y + 3, x + colW, y + 3)
        y -= 18
        for title, detail in items:
            # checkbox
            c.setStrokeColor(INK); c.setLineWidth(1.2); c.setFillColor(HexColor("#FFFFFF"))
            c.rect(x, y - 9, 12, 12, stroke=1, fill=1)
            c.setFillColor(INK); c.setFont("Helvetica-Bold", 11)
            lines = simpleSplit(f"{n}. {title}", "Helvetica-Bold", 11, colW - 24)
            for ln in lines:
                c.drawString(x + 22, y - 7, ln); y -= 13
            c.setFillColor(MUTE); c.setFont("Helvetica", 9.5)
            for ln in simpleSplit(detail, "Helvetica", 9.5, colW - 24):
                c.drawString(x + 22, y - 7, ln); y -= 12
            y -= 9
            n += 1
        y -= 6
    return y

top = y - 30
yl = draw_col(M, top, left, 1)
yr = draw_col(M + colW + 24, top, right, 7)

# vendor box
box_top = min(yl, yr) - 4
box_h = 150
c.setFillColor(INK); c.roundRect(M, box_top - box_h, W - 2 * M, box_h, 8, stroke=0, fill=1)
c.setFillColor(COPPER); c.setFont("Helvetica-Bold", 10)
c.drawString(M + 16, box_top - 22, "SIX QUESTIONS FOR EVERY VENDOR")
qs = [
    ("Where does our data go?", "Named regions; no training on our data"),
    ("Can we see every agent action?", "Exportable action logs"),
    ("Can we scope its permissions?", "Per-tool allow and deny lists"),
    ("How do you test for prompt injection?", "Red-team evidence"),
    ("What changes when the model changes?", "Notice and version pinning"),
    ("How do we stop it, and how do we leave?", "Kill switch; deletion on exit"),
]
bx = [M + 16, M + 16 + (W - 2 * M) / 2]
for i, (q, a) in enumerate(qs):
    col = i // 3; row = i % 3
    qy = box_top - 46 - row * 33
    c.setFillColor(SAND); c.setFont("Helvetica-Bold", 10.5)
    c.drawString(bx[col], qy, f"{i+1}. {q}")
    c.setFillColor(CYAN); c.setFont("Helvetica", 9.5)
    c.drawString(bx[col] + 14, qy - 13, "Good answer: " + a)

# footer
c.setFillColor(MUTE); c.setFont("Helvetica", 8.5)
c.setFillColor(COPPERD); c.setFont("Helvetica-Bold", 9)
c.drawString(M, 46, "Questions? carm.taglienti@insight.com (Insight CTO) or Arizona@insight.com.   Demo & deck: github.com/carmtag123/ai-demo")
c.setFillColor(MUTE); c.setFont("Helvetica", 8.5)
c.drawString(M, 30, "Based on the workshop \"Securing Your First AI Agent: Defending Arizona When the Attacker Is Autonomous Too\".")
c.drawString(M, 19, "Further reading: OWASP Top 10 for LLM Applications; NIST AI Risk Management Framework.")

c.showPage(); c.save()
print("saved", OUT, "box bottom y =", box_top - box_h)
