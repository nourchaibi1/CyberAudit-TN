"""Render both translations with no dynamic script data."""

from base64 import b64encode
from secrets import token_urlsafe

from jinja2 import Environment, PackageLoader, StrictUndefined

from .models import ANCS_URL, Review
from .translations import COLORS, advice, messages


def render(review: Review, lang: str, pdfs: dict[str, bytes]) -> bytes:
    """Escape all content and embed exact downloadable PDF bytes."""
    env = Environment(
        loader=PackageLoader("cyberaudit.reporting"),
        autoescape=True,
        undefined=StrictUndefined,
    )
    template = env.get_template("report.html")
    return template.render(
        r=review,
        source_url=ANCS_URL,
        nonce=token_urlsafe(24),
        lang=lang,
        languages={k: messages(k) for k in ("en", "fr")},
        colors=COLORS,
        advice=advice,
        pdfs={k: b64encode(v).decode("ascii") for k, v in pdfs.items()},
    ).encode()
