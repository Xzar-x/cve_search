"""Shared pytest fixtures for cve-search test suite."""

from pathlib import Path

import pytest

from cve_search.cache import SqliteCache
from cve_search.config import AppConfig

SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV -oX - 10.10.10.10" version="7.95">
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="10.10.10.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.2p1 Ubuntu 4ubuntu0.5" ostype="Linux" method="probed" conf="10">
          <cpe>cpe:/a:openbsd:openssh:8.2p1</cpe>
          <cpe>cpe:/o:linux:linux_kernel</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.24.0" method="probed" conf="10">
          <cpe>cpe:/a:igor_sysoev:nginx:1.24.0</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="443">
        <state state="closed" reason="reset"/>
        <service name="https" method="table" conf="3"/>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="filtered" reason="no-response"/>
        <service name="http-proxy" method="table" conf="3"/>
      </port>
      <port protocol="udp" portid="161">
        <state state="open|filtered" reason="no-response"/>
        <service name="snmp" method="table" conf="3"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="down" reason="no-response"/>
    <address addr="10.10.10.11" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="21">
        <state state="open"/>
        <service name="ftp" product="vsftpd" version="2.3.4"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


@pytest.fixture
def sample_nmap_xml() -> str:
    return SAMPLE_NMAP_XML


@pytest.fixture
def tmp_cache(tmp_path: Path) -> SqliteCache:
    return SqliteCache(tmp_path / "cache.db", ttl_seconds=3600)


@pytest.fixture
def test_config(tmp_path: Path) -> AppConfig:
    return AppConfig(
        nvd_api_key=None,
        github_token=None,
        vulners_api_key=None,
        cache_dir=tmp_path,
        cache_db_path=tmp_path / "cache.db",
    )
