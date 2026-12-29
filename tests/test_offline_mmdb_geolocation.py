#!/usr/bin/env python3

"""
Offline geolocation: with enrichment.offline_mmdb_enabled on, IP enrichment
reads local MMDB files (GeoLite2-City, GeoLite2-Country and GeoLite2-ASN
layouts) and never calls ip-api. Off, nothing changes.
"""

import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import config  # noqa: E402
import geo_utils  # noqa: E402
from database.ip_stats import IpStatsRepo  # noqa: E402
from models import Base, IpStats  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "mmdb"


class _Response:
    def raise_for_status(self):
        pass

    def json(self):
        return {
            "status": "success",
            "country": "United States",
            "countryCode": "US",
            "lat": 39.03,
            "lon": -77.5,
            "proxy": False,
            "hosting": True,
        }


@pytest.fixture
def files(tmp_path):
    """Small committed MMDB files, plus a path that is missing."""
    return SimpleNamespace(
        city=FIXTURES / "city.mmdb",
        country=FIXTURES / "country.mmdb",
        asn=FIXTURES / "asn.mmdb",
        ipv6=FIXTURES / "city-ipv6.mmdb",
        qld=FIXTURES / "city-qld.mmdb",
        corrupt=FIXTURES / "corrupt.mmdb",
        missing=tmp_path / "missing.mmdb",
    )


@pytest.fixture
def settings(monkeypatch):
    """Offline settings, and a guard that fails the test if ip-api is called."""
    state = SimpleNamespace(
        offline_mmdb_enabled=True,
        offline_mmdb_path="",
        offline_asn_mmdb_path="",
    )
    monkeypatch.setattr(geo_utils, "get_config", lambda: state)
    calls = []

    def fake_get(url, **kwargs):
        calls.append(url)
        return _Response()

    monkeypatch.setattr(geo_utils.requests, "get", fake_get)
    state.ip_api_calls = calls
    geo_utils._MMDB_READERS.clear()
    geo_utils._MMDB_FAILED.clear()
    geo_utils._PREFIX_GEO.clear()
    yield state
    for _, reader in geo_utils._MMDB_READERS.values():
        reader.close()
    geo_utils._MMDB_READERS.clear()
    geo_utils._MMDB_FAILED.clear()
    geo_utils._PREFIX_GEO.clear()


def test_city_layout_fills_the_ip_insight_fields(files, settings):
    settings.offline_mmdb_path = str(files.city)
    data = geo_utils.extract_geolocation_from_ip("8.8.8.8")
    assert data["country"] == "United States of America"
    assert data["country_code"] == "US"
    assert data["region"] == "CA"
    assert data["region_name"] == "California"
    assert data["city"] == "Mountain View"
    assert data["latitude"] == 37.386
    assert data["longitude"] == -122.0838
    assert data["timezone"] == "America/Los_Angeles"
    # Unknown, not false: the stored flags are left alone.
    assert data["is_proxy"] is None
    assert data["is_hosting"] is None
    assert settings.ip_api_calls == []


def test_asn_file_adds_asn_and_organisation(files, settings):
    settings.offline_mmdb_path = str(files.city)
    settings.offline_asn_mmdb_path = str(files.asn)
    data = geo_utils.extract_geolocation_from_ip("8.8.8.8")
    assert data["city"] == "Mountain View"
    assert data["asn"] == 15169
    assert data["org"] == "Google LLC"
    assert settings.ip_api_calls == []


def test_asn_file_alone_is_enough(files, settings):
    settings.offline_asn_mmdb_path = str(files.asn)
    data = geo_utils.extract_geolocation_from_ip("8.8.8.8")
    assert data["asn"] == 15169
    assert data["latitude"] is None


def test_country_layout_has_no_coordinates(files, settings):
    settings.offline_mmdb_path = str(files.country)
    data = geo_utils.extract_geolocation_from_ip("8.8.8.8")
    assert data["country_code"] == "US"
    assert data["city"] is None
    assert data["latitude"] is None


def test_ipv6_is_looked_up(files, settings):
    settings.offline_mmdb_path = str(files.ipv6)
    data = geo_utils.extract_geolocation_shared("2001:4860:4860::8888")
    assert data["city"] == "Mountain View"
    assert settings.ip_api_calls == []


def test_long_region_codes_are_dropped(files, settings):
    settings.offline_mmdb_path = str(files.qld)
    data = geo_utils.extract_geolocation_from_ip("1.1.1.1")
    assert data["region_name"] == "Queensland"
    assert geo_utils.extract_geolocation_from_ip("1.1.1.1")["region"] is None


def test_address_not_in_the_file_returns_none(files, settings):
    settings.offline_mmdb_path = str(files.city)
    assert geo_utils.extract_geolocation_from_ip("9.9.9.9") is None
    assert settings.ip_api_calls == []


def test_private_address_is_skipped(files, settings):
    settings.offline_mmdb_path = str(files.city)
    assert geo_utils.extract_geolocation_from_ip("192.168.1.10") is None


def test_missing_file_never_falls_back_to_ip_api(files, settings, caplog):
    settings.offline_mmdb_path = str(files.missing)
    assert geo_utils.extract_geolocation_from_ip("8.8.8.8") is None
    assert geo_utils.extract_geolocation_from_ip("8.8.4.4") is None
    assert settings.ip_api_calls == []
    warnings = [r for r in caplog.records if "cannot open MMDB" in r.getMessage()]
    assert len(warnings) == 1


def test_no_path_never_falls_back_to_ip_api(settings):
    assert geo_utils.extract_geolocation_from_ip("8.8.8.8") is None
    assert settings.ip_api_calls == []


def test_corrupt_file_never_falls_back_to_ip_api(files, settings):
    settings.offline_mmdb_path = str(files.corrupt)
    assert geo_utils.extract_geolocation_from_ip("8.8.8.8") is None
    assert settings.ip_api_calls == []


def test_replaced_file_is_reopened(files, settings, tmp_path):
    path = tmp_path / "live.mmdb"
    path.write_bytes(files.country.read_bytes())
    settings.offline_mmdb_path = str(path)
    assert geo_utils.extract_geolocation_from_ip("8.8.8.8")["city"] is None

    before = path.stat()
    path.write_bytes(files.city.read_bytes())
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
    assert geo_utils.extract_geolocation_from_ip("8.8.8.8")["city"] == "Mountain View"


def test_ipv6_in_an_ipv4_only_file_returns_none(files, settings):
    settings.offline_mmdb_path = str(files.city)
    assert geo_utils.extract_geolocation_from_ip("2001:4860:4860::8888") is None
    assert settings.ip_api_calls == []


def test_off_by_default_still_calls_ip_api(files, settings):
    settings.offline_mmdb_enabled = False
    settings.offline_mmdb_path = str(files.city)
    data = geo_utils.extract_geolocation_from_ip("8.8.8.8")
    assert settings.ip_api_calls == ["http://ip-api.com/json/8.8.8.8"]
    assert data["is_hosting"] is True


def _load_config(monkeypatch, tmp_path, yaml_text: str):
    path = tmp_path / "config.yaml"
    path.write_text(yaml_text)
    monkeypatch.setenv("CONFIG_LOCATION", str(path))
    monkeypatch.setattr(config, "_config_instance", None)
    loaded = config.Config.from_yaml()
    config.override_config_from_env(loaded)
    return loaded


def test_config_defaults_are_off(monkeypatch, tmp_path):
    for name in (
        "KRAWL_OFFLINE_MMDB_ENABLED",
        "KRAWL_OFFLINE_MMDB_PATH",
        "KRAWL_OFFLINE_ASN_MMDB_PATH",
    ):
        monkeypatch.delenv(name, raising=False)
    loaded = _load_config(monkeypatch, tmp_path, "{}\n")
    assert loaded.offline_mmdb_enabled is False
    assert loaded.offline_mmdb_path == ""
    assert loaded.offline_asn_mmdb_path == ""


def test_config_reads_yaml_and_env(monkeypatch, tmp_path):
    loaded = _load_config(
        monkeypatch,
        tmp_path,
        "enrichment:\n  offline_mmdb_enabled: true\n"
        "  offline_mmdb_path: /data/city.mmdb\n"
        "  offline_asn_mmdb_path: /data/asn.mmdb\n",
    )
    assert loaded.offline_mmdb_enabled is True
    assert loaded.offline_mmdb_path == "/data/city.mmdb"
    assert loaded.offline_asn_mmdb_path == "/data/asn.mmdb"

    monkeypatch.setenv("KRAWL_OFFLINE_MMDB_PATH", "/other/city.mmdb")
    loaded = _load_config(monkeypatch, tmp_path, "{}\n")
    assert loaded.offline_mmdb_path == "/other/city.mmdb"


def test_country_only_rows_count_as_enriched_offline():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    session.add_all(
        [
            IpStats(ip="8.8.8.8", country_code="US"),
            IpStats(ip="1.1.1.1", asn=13335),
            IpStats(ip="9.9.9.9"),
            IpStats(ip="4.4.4.4", latitude=1.0, longitude=2.0),
        ]
    )
    session.commit()
    repo = IpStatsRepo(SimpleNamespace(session=session, close_session=lambda: None))

    assert set(repo.get_unenriched_ips()) == {"8.8.8.8", "1.1.1.1", "9.9.9.9"}
    assert repo.get_unenriched_ips(country_only_ok=True) == ["9.9.9.9"]
    session.close()
