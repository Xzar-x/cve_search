"""Tests for Nmap XML parser."""

import pytest

from cve_search.nmap_parser import NmapParseError, parse_nmap_xml


def test_parse_multiport_nmap_xml(sample_nmap_xml: str) -> None:
    targets = parse_nmap_xml(sample_nmap_xml)
    assert len(targets) == 3

    ssh, http, snmp = targets
    assert (ssh.host, ssh.port, ssh.protocol, ssh.state) == ("10.10.10.10", 22, "tcp", "open")
    assert ssh.raw_product == "OpenSSH"
    assert ssh.raw_version == "8.2p1 Ubuntu 4ubuntu0.5"
    assert "cpe:/a:openbsd:openssh:8.2p1" in ssh.raw_cpes
    assert "cpe:/o:linux:linux_kernel" in ssh.raw_cpes

    assert (http.host, http.port, http.protocol) == ("10.10.10.10", 80, "tcp")
    assert http.raw_product == "nginx"
    assert "cpe:/a:igor_sysoev:nginx:1.24.0" in http.raw_cpes

    assert (snmp.host, snmp.port, snmp.protocol, snmp.state) == (
        "10.10.10.10",
        161,
        "udp",
        "open|filtered",
    )
    assert snmp.service_name == "snmp"
    assert snmp.raw_product == ""


def test_parse_nmap_xml_skips_down_hosts_and_closed_ports(sample_nmap_xml: str) -> None:
    targets = parse_nmap_xml(sample_nmap_xml)
    ports = {(t.host, t.port) for t in targets}
    assert ("10.10.10.10", 443) not in ports
    assert ("10.10.10.10", 8080) not in ports
    assert ("10.10.10.11", 21) not in ports


def test_parse_nmap_xml_fallback_hostname_and_empty_service() -> None:
    xml = """<nmaprun>
      <host>
        <hostnames><hostname name="web.ctf.local"/></hostnames>
        <ports>
          <port protocol="tcp" portid="80"><state state="open"/><service/></port>
          <port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="2.3.4"/></port>
        </ports>
      </host>
    </nmaprun>"""
    targets = parse_nmap_xml(xml)
    assert len(targets) == 1
    assert targets[0].host == "web.ctf.local"
    assert targets[0].port == 21


@pytest.mark.parametrize("bad_xml", ["", "   ", "<not_nmap/>", "<nmaprun><host></nmaprun>"])
def test_parse_nmap_xml_invalid_raises(bad_xml: str) -> None:
    with pytest.raises(NmapParseError):
        parse_nmap_xml(bad_xml)


def test_parse_nmap_xml_extracts_nse_scripts() -> None:
    xml = """<nmaprun>
      <host>
        <status state="up"/>
        <address addr="10.129.248.123" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="80">
            <state state="open"/>
            <service name="http" product="nginx" version="1.24.0"/>
            <script id="http-auth" output="&#xa;  HTTP/1.1 401 Unauthorized&#xa;  Basic realm=&quot;Zentara&quot;&#xa;"/>
            <script id="http-title" output="401 Authorization Required"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    targets = parse_nmap_xml(xml)
    assert len(targets) == 1
    scripts = {s.script_id: s.output for s in targets[0].script_outputs}
    assert 'Basic realm="Zentara"' in scripts["http-auth"]
    assert scripts["http-title"] == "401 Authorization Required"


def test_parse_nmap_xml_keeps_unknown_port_with_nse_script() -> None:
    xml = """<nmaprun>
      <host>
        <status state="up"/>
        <address addr="10.129.248.123" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="9001">
            <state state="open"/>
            <service/>
            <script id="banner" output="Custom CTF Service v1"/>
          </port>
          <port protocol="tcp" portid="9002">
            <state state="open"/>
            <service/>
            <script id="empty-script" output="   "/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    targets = parse_nmap_xml(xml)
    assert len(targets) == 1
    assert targets[0].port == 9001
    assert targets[0].service_name == "unknown"
    assert targets[0].script_outputs[0].script_id == "banner"
    assert targets[0].script_outputs[0].output == "Custom CTF Service v1"
