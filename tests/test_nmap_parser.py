"""Tests for Nmap XML parser."""

import pytest

from cve_search.nmap_parser import NmapParseError, _strip_ansi, parse_nmap_xml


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


def test_parse_nmap_xml_rejects_xxe_entities() -> None:
    xxe_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE foo [
      <!ENTITY xxe SYSTEM "file:///etc/passwd">
    ]>
    <nmaprun>
      <host>
        <address addr="10.10.10.10" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="80">
            <state state="open"/>
            <service name="http" product="&xxe;" version="1.0"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    with pytest.raises(NmapParseError):
        parse_nmap_xml(xxe_xml)


def test_parse_nmap_xml_rejects_entity_expansion() -> None:
    lolz_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE lolz [
      <!ENTITY lol "lol">
      <!ENTITY lol2 "&lol;&lol;&lol;">
    ]>
    <nmaprun>
      <host>
        <address addr="10.10.10.10" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="80">
            <state state="open"/>
            <service name="http" product="&lol2;"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    with pytest.raises(NmapParseError):
        parse_nmap_xml(lolz_xml)


def test_strip_ansi_helper() -> None:
    assert _strip_ansi("\x1b[31mRed\x1b[0m Text") == "Red Text"
    assert _strip_ansi("\x1b]0;Evil Title\x07Safe") == "Safe"
    assert _strip_ansi("\x1b]8;;https://evil.test\x1b\\Click\x1b]8;;\x1b\\") == "Click"
    assert _strip_ansi("A\x1bMB\x00C\rD\x7f\tE\nF") == "ABCD\tE\nF"


def test_parse_nmap_xml_strips_ansi_sequences() -> None:
    xml = (
        '<nmaprun><host><status state="up"/>'
        '<address addr="10.10.10.10" addrtype="ipv4"/>'
        "<ports>"
        '<port protocol="tcp" portid="80">'
        '<state state="open"/>'
        '<service name="\x1b[33mhttp\x1b[0m" '
        'product="\x1b[31mEvilNginx\x1b[0m" '
        'version="&#x1b;[1m1.24.0&#x1b;[0m" '
        'extrainfo="\x1b]0;pwned\x07Ubuntu Linux" '
        'ostype="\x1b[32mLinux\x1b[0m">'
        "<cpe>\x1b[31mcpe:/a:igor_sysoev:nginx:1.24.0\x1b[0m</cpe>"
        "</service>"
        '<script id="http-title" output="\x1b[31mHacked\x1b[0m&#xa;\x1b]0;title\x07Line&#x9;2&#13;"/>'
        "</port>"
        "</ports></host></nmaprun>"
    )
    targets = parse_nmap_xml(xml)
    assert len(targets) == 1
    target = targets[0]
    assert target.service_name == "http"
    assert target.raw_product == "EvilNginx"
    assert target.raw_version == "1.24.0"
    assert target.extrainfo == "Ubuntu Linux"
    assert target.ostype == "Linux"
    assert target.raw_cpes == ["cpe:/a:igor_sysoev:nginx:1.24.0"]
    assert len(target.script_outputs) == 1
    assert target.script_outputs[0].script_id == "http-title"
    assert target.script_outputs[0].output == "Hacked\nLine\t2"
    for val in (
        target.service_name,
        target.raw_product,
        target.raw_version,
        target.extrainfo,
        target.ostype,
        target.raw_cpes[0],
        target.script_outputs[0].output,
    ):
        assert "\x1b" not in val
        assert "\x07" not in val
        assert "\r" not in val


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


def test_parse_nmap_xml_extracts_tunnel_attribute() -> None:
    xml = """<nmaprun>
      <host>
        <status state="up"/>
        <address addr="10.10.10.10" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="8443">
            <state state="open"/>
            <service name="http" product="nginx" version="1.24.0" tunnel="\x1b[31mSSL\x1b[0m"/>
          </port>
          <port protocol="tcp" portid="80">
            <state state="open"/>
            <service name="http" product="nginx" version="1.24.0"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    targets = parse_nmap_xml(xml)
    assert len(targets) == 2
    assert targets[0].port == 80 and targets[0].tunnel == ""
    assert targets[1].port == 8443 and targets[1].tunnel == "ssl"
