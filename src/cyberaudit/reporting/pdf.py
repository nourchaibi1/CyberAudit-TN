"""A4 publication layout with bounded text columns and flowing evidence."""

from io import BytesIO
from pathlib import Path

import reportlab
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

from .models import ANCS_URL, Review
from .translations import COLORS, advice, messages

NAVY = "#102940"
TEAL = "#08766F"
GRAY = "#466077"
LIGHT = "#EAF2F5"
W, H = A4
LEFT = 42
WIDTH = W - 2 * LEFT


class Surface:
    """Coordinate A4 page headers, evidence breaks and footer placement."""

    def __init__(self, lang: str, simulated: bool):
        self.t = messages(lang)
        self.stream = BytesIO()
        fonts = Path(reportlab.__file__).parent / "fonts"
        for face, name in [("Body", "Vera.ttf"), ("Strong", "VeraBd.ttf")]:
            if face not in pdfmetrics.getRegisteredFontNames():
                pdfmetrics.registerFont(TTFont(face, str(fonts / name)))
        self.c = Canvas(self.stream, pagesize=A4, pageCompression=1)
        self.c.setTitle(self.t["title"])
        self.c.setAuthor("CyberAudit-TN")
        self.tag = self.t["sim" if simulated else "real"]
        self.y = 0.0
        self.section = ""

    def box(self, x: float, y: float, w: float, h: float, color: str) -> None:
        self.c.setFillColor(HexColor(color))
        self.c.rect(x, H - y - h, w, h, stroke=0, fill=1)

    def text(
        self,
        x: float,
        y: float,
        s: str,
        size: float = 10,
        color: str = NAVY,
        bold: bool = False,
    ) -> None:
        self.c.setFillColor(HexColor(color))
        self.c.setFont("Strong" if bold else "Body", size)
        self.c.drawString(x, H - y, s)

    def lines(self, s: str, width: float, size: float) -> list[str]:
        """Wrap even unbroken tokens without altering the input document."""
        out = []
        for paragraph in s.expandtabs(4).split("\n"):
            line = ""
            used = 0.0
            for char in paragraph:
                w = pdfmetrics.stringWidth(char, "Body", size)
                if used + w > width:
                    cut = line.rfind(" ") + 1 or len(line)
                    out.append(line[:cut])
                    line = line[cut:]
                    used = pdfmetrics.stringWidth(line, "Body", size)
                line += char
                used += w
            out.append(line)
        return out


class Document(Surface):
    def __init__(self, r: Review, lang: str):
        super().__init__(lang, r.simulated)
        self.r = r

    def page(self, heading: str) -> None:
        self.c.showPage()
        self.box(0, 0, W, 5, TEAL)
        self.text(LEFT, 30, "CyberAudit-TN   /   " + self.tag, 9, TEAL, True)
        self.text(306, 30, self.r.session, 8, GRAY)
        self.text(LEFT, 73, heading, 19, NAVY, True)
        self.box(LEFT, 789, WIDTH, 1, LIGHT)
        self.text(LEFT, 811, self.t["generated"] + "   " + self.r.generated, 8, GRAY)
        self.text(
            481,
            811,
            self.t["page"] + "  /  " + str(self.c.getPageNumber()),
            8,
            TEAL,
            True,
        )
        self.y = 99

    def cover(self) -> None:
        t, r = self.t, self.r
        self.box(0, 0, W, 452, NAVY)
        self.box(LEFT, 60, 6, 23, "#35CDB7")
        self.text(60, 78, "CyberAudit-TN", 16, "#FFFFFF", True)
        self.text(LEFT, 201, self.tag.upper(), 11, "#6FE1D0", True)
        self.text(LEFT, 251, t["title"], 29, "#FFFFFF", True)
        self.text(
            LEFT,
            295,
            "Windows    /    ANCS 3.1    /    " + t["session"] + " " + r.session,
            10,
            LIGHT,
        )
        self.box(LEFT, 388, WIDTH, 3, "#41C9B3")
        self.y = 507
        for key, v in [
            ("date", r.assessment or t["absent"]),
            ("env", r.environment),
            ("generated", r.generated),
        ]:
            self.text(LEFT, self.y, t[key].upper(), 9, TEAL, True)
            self.text(
                LEFT,
                self.y + 22,
                v,
                min(12, 12 * WIDTH / pdfmetrics.stringWidth(v, "Body", 12)),
            )
            self.y += 68
        self.text(LEFT, 777, t["notice"], 8, GRAY)
        self.text(LEFT, 812, r.session, 8, GRAY)
        self.text(481, 812, t["page"] + "  /  1", 8, TEAL, True)

    def ensure(self, h: float) -> None:
        if self.y + h > 776:
            self.page(self.section + "  /  " + self.t["more"])

    def section_text(self, label: str, s: str) -> None:
        self.ensure(38)
        self.text(LEFT, self.y, label, 10, TEAL, True)
        self.y += 15
        for line in self.lines(s, WIDTH - 4, 9):
            self.ensure(13)
            self.text(LEFT, self.y, line, 9)
            self.y += 13
        self.y += 10

    def summary(self) -> None:
        t, r = self.t, self.r
        self.page(t["overview"])
        self.section = t["overview"]
        for i, (key, value) in enumerate(
            [
                ("checks", len(r.checks)),
                ("findings", r.findings),
                ("confirmed", f"{r.confirmed}/{r.controls}"),
                ("pending", r.controls),
            ]
        ):
            x = LEFT + 129 * i
            self.box(x, 96, 123, 63, LIGHT)
            self.text(x + 8, 125, str(value), 18, TEAL, True)
            for line, label in enumerate(self.lines(t[key], 109, 8)):
                self.text(x + 8, 141 + line * 10, label.rstrip(), 8)
        self.y = 186
        self.section_text(t["scope"], t["scopeText"])
        self.section_text(t["method"], t["methodText"])
        self.text(LEFT, self.y, t["distribution"], 11, NAVY, True)
        self.y += 21
        for status, color in COLORS.items():
            n = r.counts.get(status, 0)
            self.text(LEFT, self.y, t[status], 9)
            self.box(216, self.y - 7, 295, 7, LIGHT)
            self.box(216, self.y - 7, 295 * n / len(r.checks), 7, color)
            self.text(526, self.y, str(n), 9, color, True)
            self.y += 18
        self.y += 12
        self.section_text(
            t["coverage"],
            f"{t['recorded']} : {r.mapped}/{len(r.checks)}     |     {t['verified']} : {r.verified}     |     {t['draft']} : {len(r.references) - r.verified}",
        )
        self.box(LEFT, self.y - 10, WIDTH, 6, "#899BAB")
        self.box(LEFT, self.y - 10, WIDTH * r.verified / len(r.references), 6, TEAL)
        self.y += 17
        self.section_text(t["manual"], t["reviewText"])
        self.section_text(
            t["limits"], t["limitText"] + " " + t["missing"] + " : " + str(r.missing)
        )

    def tables(self) -> None:
        r, t = self.r, self.t
        self.page(t["results"])
        self.section = t["results"]

        def row(
            cells: list[str], starts: list[int], index: int, color: str = NAVY
        ) -> None:
            self.box(
                LEFT,
                self.y - 13,
                WIDTH,
                19,
                NAVY if not index else LIGHT if index % 2 else "#FFFFFF",
            )
            for j, (x, value) in enumerate(zip(starts, cells, strict=True)):
                self.text(
                    x,
                    self.y,
                    value,
                    8,
                    "#FFFFFF" if not index else color if j == 2 else NAVY,
                    j == 2 and bool(index),
                )
            self.y += 20

        a = [49, 202, 396]
        row([t["key"], t["topic"], t["distribution"]], a, 0)
        for i, c in enumerate(r.checks, 1):
            row([c.id, t[c.id], t[c.status]], a, i, COLORS[c.status])
        self.y += 16
        self.text(LEFT, self.y, t["refs"] + "   /   ANCS", 12, TEAL, True)
        self.y += 19
        self.text(LEFT, self.y, r.source, 8, TEAL)
        self.c.linkURL(
            ANCS_URL,
            (
                LEFT,
                H - self.y - 3,
                LEFT + pdfmetrics.stringWidth(r.source, "Body", 8),
                H - self.y + 10,
            ),
        )
        self.y += 25
        b = [49, 92, 224, 282, 348, 442]
        row(["ID", t["key"], "ANCS", t["page"], t["refState"], t["linkState"]], b, 0)
        for i, ref in enumerate(r.references, 1):
            check = next(c.id for c in r.checks if ref in c.links)
            row(
                [
                    ref.id,
                    check,
                    ref.ref,
                    ref.pages,
                    t["verified" if ref.source_verified else "draft"],
                    t["verified" if ref.verified else "draft"],
                ],
                b,
                i,
                TEAL,
            )
            self.c.linkURL(ref.url, (b[2], H - self.y + 16, b[4] - 8, H - self.y + 31))
        self.y += 12
        self.section_text(t["reg"] + "  /  MANUAL_REVIEW", t["reviewText"])

    def detail(self) -> None:
        t, r = self.t, self.r
        for i, c in enumerate(r.checks):
            self.section = c.id
            parts = [
                (t["expected"], c.expected or t["absent"]),
                (t["evidence"] + "  /  " + t["observed"], c.observed or t["absent"]),
                (t["recommend"], advice(c, t)),
            ]
            needed = 82 + sum(
                25 + 13 * len(self.lines(s, WIDTH - 4, 9)) for _, s in parts
            )
            if i == 0 or self.y + min(needed, 670) > 776:
                self.page(t["details"])
                self.text(LEFT, self.y, t["raw"], 8, GRAY)
                self.y += 24
            self.box(LEFT, self.y - 11, 4, 34, COLORS[c.status])
            self.text(LEFT + 12, self.y, t[c.id] + "   /   " + c.id, 10, NAVY, True)
            self.text(
                LEFT + 12,
                self.y + 17,
                c.status.value + "   /   " + t[c.status],
                8,
                COLORS[c.status],
                True,
            )
            self.text(410, self.y + 17, c.collected or t["absent"], 8, GRAY)
            self.y += 38
            self.text(
                LEFT,
                self.y,
                "ANCS   "
                + "   •   ".join(f"{ref.ref}  p. {ref.pages}" for ref in c.links)
                + "     /     MANUAL_REVIEW",
                8,
                GRAY,
            )
            self.y += 21
            for label, value in parts:
                self.section_text(label, value)
            self.box(LEFT, self.y, WIDTH, 1, LIGHT)
            self.y += 24
        self.section = t["integrity"]
        self.ensure(262)
        self.text(LEFT, self.y, t["integrity"], 13, TEAL, True)
        self.y += 20
        self.text(LEFT, self.y, t["session"] + "   /   " + r.session, 9, GRAY)
        self.y += 21
        for label, fingerprint in [
            (t["auditHash"], r.audit_digest),
            (t["mappingHash"], r.mapping_digest),
        ]:
            self.section_text(
                label + "   /   SHA-256",
                fingerprint.sha256 if fingerprint else t["absent"],
            )
        self.section_text(
            t["comparison"], t["matched"] if r.compared else t["unchecked"]
        )
        self.section_text(t["redaction"], t[r.redaction] + ". " + t["integrityNote"])
        self.section = t["conclusion"]
        self.section_text(t["conclusion"], t["end"])


def render(review: Review, lang: str) -> bytes:
    """Build a self-contained PDF in memory."""
    d = Document(review, lang)
    d.cover()
    d.summary()
    d.tables()
    d.detail()
    d.c.save()
    return d.stream.getvalue()
