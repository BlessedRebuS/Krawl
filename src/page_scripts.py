"""Which pages may run JavaScript in a browser.

AI pages are written from the visitor's path and query, so their scripts stay
blocked. Pages the operator uploaded, or that ship with Krawl, keep theirs, but
sandboxed: this origin also serves the dashboard, and a sandboxed page gets an
origin of its own, without the admin session.
"""

from responses import ECHO_CSP

# No allow-same-origin: that would hand the page the dashboard's origin back.
SANDBOX = "sandbox allow-scripts allow-forms allow-popups allow-modals"


def script_policy(allow_scripts: bool) -> dict[str, str]:
    """The headers for a page that may, or may not, run its own scripts."""
    return {"Content-Security-Policy": SANDBOX if allow_scripts else ECHO_CSP}
