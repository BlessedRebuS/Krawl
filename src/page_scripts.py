"""Which JavaScript a honeypot page may run (issue #393).

The operator's scripts run, a visitor's never do. AI pages are written from the
visitor's path and query, so their own scripts stay blocked and only the
operator's snippet runs, picked out by a nonce made for that one response.
Pages the operator uploaded, or that ship with Krawl, keep their own scripts.

Any page that runs scripts is sandboxed: this origin also serves the dashboard,
and a sandboxed page gets an origin of its own, without the admin session.
"""

import re
import secrets

from config import get_config
from responses import ECHO_CSP

MAX_CUSTOM_JS_LENGTH = 100_000

# No allow-same-origin: that would hand the page the dashboard's origin back.
SANDBOX = "sandbox allow-scripts allow-forms allow-popups allow-modals"

_DOCTYPE = re.compile(r"\s*<!doctype[^>]*>", re.I)


def _script_tag(js: str, nonce: str) -> str:
    # "</script" would close the tag early and "<!--" can keep it from closing.
    # Both escapes leave a JavaScript string with the same value.
    js = re.sub(r"</(?=script)", r"<\\/", js, flags=re.I).replace("<!--", r"<\!--")
    return f'<script nonce="{nonce}">{js}</script>'


def with_scripts(
    content: str, content_type: str, allow_scripts: bool = False, custom_js: str = ""
) -> tuple[str, dict[str, str]]:
    """The page with the operator's snippet added, and the headers to send.

    `custom_js` is the page's own snippet; without one the deception.custom_js
    default applies. Only HTML pages get a snippet.
    """
    js = ""
    if content_type == "text/html":
        js = (custom_js or "").strip() or get_config().deception_custom_js.strip()

    policy = SANDBOX if allow_scripts else ECHO_CSP
    if js:
        nonce = secrets.token_urlsafe(16)
        # Before all page content, so no unclosed tag in it can swallow the nonce.
        doctype = _DOCTYPE.match(content)
        start = doctype.end() if doctype else 0
        content = content[:start] + _script_tag(js, nonce) + content[start:]
        if not allow_scripts:
            # strict-dynamic lets the snippet load further scripts by itself.
            policy = f"script-src 'nonce-{nonce}' 'strict-dynamic'; {SANDBOX}"
    return content, {"Content-Security-Policy": policy}
