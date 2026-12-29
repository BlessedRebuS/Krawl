"""Stored values never reach the dashboard as code (GHSA-qq62-gpm9-v6hr).

An IPv6 zone ("2a00::%<anything>") passed ip_address(), so a client could store
quotes in its address and have an inline handler run them on click.
"""

import asyncio
import json
import re
import shutil
import subprocess
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace

import pytest
from jinja2 import nodes

from config import get_config
from dependencies import _safe_url, get_templates
from ip_utils import is_ignored_ip

TEMPLATES = Path(__file__).resolve().parent.parent / "src" / "templates"
JINJA = TEMPLATES / "jinja2"
PAYLOAD = "2a00::%'+alert(1)+'"
# onclick="", @click.prevent="", :class="", x-data="": all evaluated as JS.
HANDLER = re.compile(r"""\s(?:on[a-z]+|@[\w.:-]+|:[\w.-]+|x-[\w.:-]+)="([^"]*)\"""")


@pytest.mark.parametrize(
    "address",
    [PAYLOAD, "2a00::%<img src=x onerror=alert(1)>", "fe80::1%eth0", "2a00::1%1"],
)
def test_zoned_addresses_are_ignored(address):
    assert is_ignored_ip(address, [], ignore_ipv6=False) is True


@pytest.mark.parametrize("address", ["2a00::1", "::ffff:8.8.4.4", "8.8.4.4"])
def test_plain_addresses_are_still_tracked(address):
    assert is_ignored_ip(address, [], ignore_ipv6=False) is False


def test_handlers_never_quote_a_template_value():
    """HTML escaping is undone before the handler runs; only tojson is safe."""
    unsafe = []
    for path in JINJA.rglob("*.html"):
        text = path.read_text()
        for m in HANDLER.finditer(text):
            open_quotes = re.sub(r"'[^'{]*'", "", m[1])  # drop closed literals
            if re.search(r"'[^']*\{\{", open_quotes):
                unsafe.append(f"{path.name}:{text[: m.start()].count(chr(10)) + 1}")
    assert unsafe == []


class _Handlers(HTMLParser):
    def __init__(self):
        super().__init__()
        self.found = []

    def handle_starttag(self, tag, attrs):
        self.found += [v for k, v in attrs if k.startswith(("@", "on")) and v]


@pytest.mark.parametrize("value", [PAYLOAD, 'a"b', "</script><b>", "a\\'b", "8.8.4.4"])
def test_every_handler_argument_renders_as_one_json_string(value):
    """Render each real handler expression as the browser would decode it."""
    env = get_templates().env
    checked = 0
    for path in JINJA.rglob("*.html"):
        for m in HANDLER.finditer(path.read_text()):
            for expr in re.findall(r"\{\{[^}]*tojson[^}]*\}\}", m[1]):
                name = next(env.parse(expr).find_all(nodes.Name)).name
                # Any attribute of the row resolves to the hostile value.
                row = type("Row", (dict,), {"__missing__": lambda s, k: value})()
                ctx = {name: row if "." in expr.split("|")[0] else value}
                parser = _Handlers()
                parser.feed(env.from_string(f'<a onclick="{expr}">').render(ctx))
                assert len(parser.found) == 1, (path.name, expr)
                literal = parser.found[0]
                assert "'" not in literal
                assert value.startswith(json.loads(literal)), (path.name, expr)
                checked += 1
    assert checked > 30


def test_scripts_escape_values_put_in_markup():
    js = TEMPLATES / "static" / "js"
    popup = (js / "map.js").read_text().split("marker.bindPopup(", 1)[1]
    popup = popup.split("return marker;", 1)[0]
    assert "${ip.ip}" not in popup
    assert "openIpInsight('" not in popup
    delete = (js / "dashboard.js").read_text()
    delete = delete.split("window.deleteSearchGeneratedPage", 1)[1].split("};", 1)[0]
    assert "Delete \"' + path" not in delete
    assert "'Deleted ' + path" not in delete


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
@pytest.mark.parametrize(
    ("script", "name"), [("charts.js", "_escapeHtml"), ("dashboard.js", "escapeHtml")]
)
def test_script_escapers_are_safe_inside_attributes(script, name):
    """A campaign's path lands in title="" and aria-label="" (Threats tab)."""
    source = (TEMPLATES / "static" / "js" / script).read_text()
    body = re.search(rf"^function {name}\(.*?^\}}", source, re.M | re.S)[0]
    value = "/a\"onfocus='x'<b>&"
    out = subprocess.run(  # noqa: S603
        [
            shutil.which("node"),
            "-e",
            f"{body}\nconsole.log({name}({json.dumps(value)}))",
        ],
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert out and not set("\"'<>") & set(out)
    assert unescape(out) == value


@pytest.mark.parametrize(
    "template", ["generated_pages_table.html", "search_results.html"]
)
def test_generated_page_buttons_do_not_run_the_path(template):
    """The delete/view buttons of a page requested as /x');<code>;(' ."""
    path = "/reports/q4');window.__pwn=document.domain;('"
    env = get_templates().env
    source = (JINJA / "dashboard" / "partials" / template).read_text()
    exprs = [
        expr
        for m in HANDLER.finditer(source)
        for expr in re.findall(r"\{\{[^}]*\.path[^}]*\}\}", m[1])
    ]
    assert exprs
    for expr in exprs:
        name = next(env.parse(expr).find_all(nodes.Name)).name
        parser = _Handlers()
        parser.feed(
            env.from_string(f'<a onclick="{expr}">').render({name: {"path": path}})
        )
        assert "'" not in parser.found[0] and json.loads(parser.found[0]) == path


def test_safe_url_keeps_local_links_on_this_site():
    for url in ("//h", "/\\h", "/\t/h", "/\n\\h", "\t//h", "java\nscript:x", "\\\\h"):
        assert _safe_url(url) == "", repr(url)
    for url in ("/", "/a//b\\c", "/a?b=1", "https://h/x"):
        assert _safe_url(url) == url


def test_links_to_captured_pages_hide_the_dashboard_path():
    """The referrer holds the secret path, so stored pages must not get it."""
    links = [
        (path.name, tag)
        for path in JINJA.rglob("*.html")
        for tag in re.findall(r"<a [^>]*\.path\b[^>]*>", path.read_text())
    ]
    assert len(links) >= 5
    for name, tag in links:
        if 'target="_blank"' in tag:
            assert "safe_url" in tag and 'rel="noopener noreferrer"' in tag, name


def test_no_dashboard_script_comes_from_another_host():
    js = TEMPLATES / "static" / "js"
    for path in [*js.glob("*.js"), *JINJA.rglob("*.html")]:
        text = path.read_text()
        assert not re.search(r"""(?:<script[^>]*src|\.src)\s*=\s*["'`]https?:""", text)
    assert "static/vendor/js/jszip.min.js" in (js / "dashboard.js").read_text()
    assert (TEMPLATES / "static/vendor/js/jszip.min.js").is_file()


@pytest.mark.parametrize("content_type", ["text/html", "application/xml"])
def test_generated_pages_cannot_run_scripts(monkeypatch, content_type):
    from starlette.requests import Request

    from generative_ai import GeneratedReply
    from routes import honeypot

    async def generate(*_):
        return GeneratedReply("<script>x</script>", content_type, 200, True)

    monkeypatch.setattr(honeypot, "_page_response", lambda _: None)
    monkeypatch.setattr(honeypot, "_should_return_error", lambda _: False)
    monkeypatch.setattr(honeypot, "should_use_ai_for_path", lambda _: True)
    monkeypatch.setattr(honeypot, "generate_html_for_path", generate)
    tracker = SimpleNamespace(
        is_suspicious_user_agent=lambda _: False, record_access=lambda **_: 1
    )
    state = SimpleNamespace(config=None, tracker=tracker)
    get_config().deception_custom_js = ""
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/p",
        "query_string": b"",
        "headers": [],
        "client": ("198.51.100.20", 1),
        "app": SimpleNamespace(state=state),
    }
    response = asyncio.run(honeypot.trap_page(Request(scope), "p"))
    assert response.media_type == content_type
    assert response.headers["content-security-policy"] == "script-src 'none'"


@pytest.mark.parametrize(
    ("action", "ip", "status", "stored"),
    [
        ("ban", " 192.168.1.100 ", 200, "192.168.1.100"),
        ("ban", "2a00::1", 200, "2a00::1"),
        ("ban", "<img src=x>", 400, None),
        ("ban", PAYLOAD, 400, None),
        ("ban", "10.0.0.0/8", 400, None),
        ("unban", PAYLOAD, 200, PAYLOAD),
        ("reset", PAYLOAD, 200, PAYLOAD),
    ],
)
def test_only_an_address_can_be_banned(monkeypatch, action, ip, status, stored):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from routes import api

    seen = []
    stats = SimpleNamespace(
        force_ban=lambda ip: seen.append(ip) or True,
        set_ban_override=lambda ip, _: seen.append(ip) or True,
    )
    monkeypatch.setattr(api, "get_db", lambda: SimpleNamespace(ip_stats=stats))
    app = FastAPI()
    app.include_router(api.router)
    app.dependency_overrides[api.require_auth] = lambda: None
    reply = TestClient(app).post("/api/ban-override", json={"ip": ip, "action": action})
    assert reply.status_code == status
    assert seen == ([stored] if stored else [])
