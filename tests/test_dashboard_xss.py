"""Stored values never reach the dashboard as code (GHSA-qq62-gpm9-v6hr).

An IPv6 zone ("2a00::%<anything>") passed ip_address(), so a client could store
quotes in its address and have an inline handler run them on click.
"""

import json
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest
from jinja2 import nodes

from dependencies import get_templates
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
