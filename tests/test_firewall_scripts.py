"""The firewall exports are valid shell, and the plugin scripts never run a download."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from firewall import format_banlist

ROOT = Path(__file__).resolve().parent.parent
IPS = ["203.0.113.7", "2001:db8::7", "198.51.100.23"]


@pytest.mark.parametrize("fwtype", ["iptables", "nftables"])
@pytest.mark.parametrize("ips", [IPS, IPS[:1], IPS[1:2]])
def test_ruleset_exports_are_valid_shell(fwtype, ips):
    # The nftables export used to be a syntax error, so it blocked nobody.
    done = subprocess.run(
        ["bash", "-n"],
        input=format_banlist(fwtype, ips),
        text=True,
        capture_output=True,
    )
    assert (done.returncode, done.stderr) == (0, "")


def test_nftables_export_splits_the_address_families():
    out = format_banlist("nftables", IPS)
    assert "blacklist { 203.0.113.7, 198.51.100.23 }" in out
    assert "blacklist6 { 2001:db8::7 }" in out
    assert "blacklist6" not in format_banlist("nftables", IPS[:1])


def _run_plugin(tmp_path, name, response, input_rules="-P INPUT ACCEPT\n"):
    """Run a plugin script against stub commands; return (process, ruleset, marker)."""
    if not shutil.which("bash"):
        pytest.skip("bash is not installed")
    (tmp_path / "response").write_text(response)
    (tmp_path / "input").write_text(input_rules)
    stubs = {
        "curl": 'cat "$STUB/response"',
        "sudo": 'exec "$@"',
        "iptables": 'cat "$STUB/input"',
        "ip6tables": '[ "$2" = -S ] && echo "-P INPUT ACCEPT"',
        "iptables-restore": 'cat >> "$STUB/applied"',
        "ip6tables-restore": 'cat >> "$STUB/applied"',
        "nft": '[ "$1" = list ] && exit 1; cat >> "$STUB/applied"',
    }
    for command, body in stubs.items():
        stub = tmp_path / command
        stub.write_text(f"#!/bin/bash\n{body}\n")
        stub.chmod(0o755)
    done = subprocess.run(
        ["bash", str(ROOT / "plugins" / name / f"krawl-{name}.sh")],
        env={"PATH": f"{tmp_path}:/usr/bin:/bin", "STUB": str(tmp_path)},
        cwd=tmp_path,
        text=True,
        capture_output=True,
    )
    applied = tmp_path / "applied"
    return done, applied.read_text() if applied.exists() else ""


@pytest.mark.parametrize("name", ["iptables", "nftables"])
def test_plugin_ignores_everything_that_is_not_an_ip(tmp_path, name):
    hostile = "\n".join(
        [
            "203.0.113.7",
            "touch pwned",
            "$(touch pwned)",
            "1.2.3.4 -j ACCEPT",
            "0.0.0.0/0",
            "999.1.1.1",
            "} ; flush ruleset",
            "2001:db8::7",
        ]
    )
    done, applied = _run_plugin(tmp_path, name, hostile)
    assert done.returncode == 0, done.stderr
    assert not (tmp_path / "pwned").exists()
    assert "203.0.113.7" in applied and "2001:db8::7" in applied
    assert not re.search(r"touch|ACCEPT|0\.0\.0\.0|999|flush", applied)
    assert "skipped 6 lines" in done.stderr


@pytest.mark.parametrize("name", ["iptables", "nftables"])
def test_plugin_changes_nothing_without_ips(tmp_path, name):
    for response, code in (("", 0), ("<html>login</html>", 1)):
        done, applied = _run_plugin(tmp_path, name, response)
        assert (done.returncode, applied) == (code, "")


def test_iptables_plugin_adds_only_missing_rules(tmp_path):
    present = "-P INPUT ACCEPT\n-A INPUT -s 203.0.113.7/32 -j DROP\n"
    _, applied = _run_plugin(
        tmp_path, "iptables", "203.0.113.7\n203.0.113.8\n203.0.113.8\n", present
    )
    assert applied == "*filter\n-A INPUT -s 203.0.113.8/32 -j DROP\nCOMMIT\n"
