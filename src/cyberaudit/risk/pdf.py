"""A4 matrix and register with the same counts as the interactive view."""

from collections.abc import Callable

from cyberaudit.reporting.pdf import GRAY, LEFT, LIGHT, NAVY, TEAL, WIDTH, Surface

from .report import RiskView


def draw(
    d: Surface, v: RiskView, page: Callable[[], None], line: Callable[[str, bool], None]
) -> None:
    t = v.t
    r = v.reg
    page()
    d.text(LEFT, 93, t["summary"], 19, NAVY, True)
    for i, key in enumerate(("validated", "provisional", "awaiting", "evidence")):
        x = LEFT + i * 128
        d.box(x, 113, 123, 55, LIGHT)
        d.text(x + 9, 131, t[key], 9, GRAY)
        d.text(x + 9, 156, str(r.states[key]), 16, TEAL, True)
    d.text(LEFT, 203, t["matrix"], 13, NAVY, True)
    d.text(LEFT, 225, t["likelihood"], 9, GRAY)
    d.text(350, 203, t["distribution"], 12, NAVY, True)
    for i, y in enumerate(range(5, 0, -1)):
        top = 236 + i * 39
        d.text(LEFT + 4, top + 22, str(y), 10, GRAY, True)
        for x in range(1, 6):
            left = LEFT + 24 + (x - 1) * 50
            d.box(left, top, 47, 36, v.colors[r.method.classify(x * y)])
            d.text(left + 17, top + 23, str(r.cells[y, x]), 12, NAVY, True)
            if i == 4:
                d.text(left + 19, 449, str(x), 10, GRAY, True)
    d.text(166, 469, t["impact"], 9, GRAY)
    for i, key in enumerate(v.levels):
        top = 228 + 54 * i
        d.box(350, top, 10, 10, v.colors[key])
        d.text(368, top + 9, t[key] + "   " + v.ranges[key], 10, NAVY, True)
        d.text(525, top + 9, str(r.counts[key]), 10, TEAL, True)
        d.box(350, top + 18, 190, 6, LIGHT)
        d.box(350, top + 18, 190 * r.counts[key] / max(1, r.scored), 6, v.colors[key])
        d.text(350, top + 37, r.method.window(key, t["days"]), 8, GRAY)
    d.y = 505
    line(t["scope"], True)
    line(t["method"], False)
    line(t["legend"], False)
    d.y += 20
    line(t["priority"], True)
    for e in v.entries[:4]:
        if not e.score:
            break
        line(
            f"{e.score}   {t[e.severity]}   /   {e.id}   /   {e.finding[:46]}   /   {t[e.validation]}",
            False,
        )
    if not r.scored:
        line(t["unscored"] + " · " + str(len(v.entries)), False)
    for queue in (False, True):
        items = [e for e in v.entries if (e.score is None) == queue]
        if not items:
            continue

        def section() -> None:
            page()
            line(
                (t["review"] if queue else t["register"]) + "   /   " + t["plan"], True
            )
            d.y += 12

        section()
        for e in items:
            fields = [
                (t["description"], e.description),
                (
                    t["source"],
                    f"{e.provider} · {e.assessment} · {e.status} · {t[e.confidence]}",
                ),
                (t["validation"], f"{t[e.validation]}   /   {e.refs}"),
                (t["rationale"], e.rationale),
                (t["consequence"], e.consequence),
                (t["action"], e.action),
                (t["verify"], e.verification),
                (
                    t["treatment"],
                    f"{t[e.treatment]}   /   {t['owner']} · {e.owner or '—'}   /   {t['target']} · {e.target or '—'}",
                ),
                (t["time"], e.timeframe),
                (t["progress"], t[e.progress]),
                (t["notes"], e.notes),
            ]
            lines = [k + " · " + val for k, val in fields if val]
            height = (
                54
                + 14 * sum(len(d.lines(s, WIDTH - 8, 9)) for s in lines)
                + 14 * len(d.lines(e.finding, WIDTH - 60, 10))
            )
            if d.y > 115 and d.y + height > 773:
                section()
            d.box(LEFT, d.y - 10, WIDTH, 22, LIGHT)
            d.box(LEFT, d.y - 10, 5, 22, v.colors.get(e.severity, GRAY))
            d.text(LEFT + 12, d.y + 5, e.id, 10, NAVY, True)
            calc = f"{e.likelihood} × {e.impact} = {e.score}   /   " if e.score else ""
            d.text(LEFT + 200, d.y + 5, calc + t[e.severity], 10, NAVY, True)
            d.y += 29
            line(e.finding, True)
            for s in lines:
                line(s, False)
            d.y += 24
