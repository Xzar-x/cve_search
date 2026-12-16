"""Parser for Nmap XML (-oX) output into ServiceTarget records."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException

from cve_search.models import ScriptOutput, ServiceTarget

if TYPE_CHECKING:
    from xml.etree.ElementTree import Element

_OPEN_STATES = {"open", "open|filtered"}

# ANSI escape sequence & control-character sanitization
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_OSC_XML_SAFE_RE = re.compile(r"\x1b\][^\x07\x1b<>\"']*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]")
_ANSI_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")
_C0_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_XML_ILLEGAL_C0_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_XML_ESC_CHARREF_RE = re.compile(r"&#(?:x0*1[bB]|0*27);")
_XML_BEL_CHARREF_RE = re.compile(r"&#(?:x0*7|0*7);")


class NmapParseError(ValueError):
    """Raised when Nmap XML input is empty, malformed, or not an nmaprun document."""


def _strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences (OSC/CSI/ESC) and C0 control chars, keeping \\n and \\t."""
    if not text:
        return text
    cleaned = _ANSI_OSC_RE.sub("", text)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _ANSI_ESC_RE.sub("", cleaned)
    cleaned = _C0_CONTROL_RE.sub("", cleaned)
    return cleaned


def _sanitize_xml_ansi(xml_content: str) -> str:
    """Strip ANSI escape sequences and XML-illegal C0 control bytes before XML 1.0 parsing."""
    cleaned = _XML_ESC_CHARREF_RE.sub("\x1b", xml_content)
    cleaned = _XML_BEL_CHARREF_RE.sub("\x07", cleaned)
    cleaned = _ANSI_OSC_XML_SAFE_RE.sub("", cleaned)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _ANSI_ESC_RE.sub("", cleaned)
    cleaned = _XML_ILLEGAL_C0_RE.sub("", cleaned)
    return cleaned


def _extract_host_address(host_el: Element) -> str:
    """Extract preferred IPv4/IPv6 address or fallback hostname from a <host> element."""
    addresses = host_el.findall("address")
    for preferred_type in ("ipv4", "ipv6"):
        for addr_el in addresses:
            if addr_el.get("addrtype") == preferred_type and addr_el.get("addr"):
                return _strip_ansi(addr_el.get("addr", "")).strip()
    for addr_el in addresses:
        if addr_el.get("addr"):
            return _strip_ansi(addr_el.get("addr", "")).strip()

    for hostname_el in host_el.findall("./hostnames/hostname"):
        name = _strip_ansi(hostname_el.get("name") or "").strip()
        if name:
            return name
    return "unknown"


def parse_nmap_xml(xml_content: str) -> list[ServiceTarget]:
    """Parse Nmap XML string into a sorted list of open ServiceTarget instances."""
    if not xml_content or not xml_content.strip():
        raise NmapParseError("Pusty dokument XML Nmap.")

    sanitized_xml = _sanitize_xml_ansi(xml_content)
    try:
        root = ET.fromstring(sanitized_xml)
    except (ET.ParseError, DefusedXmlException) as exc:
        raise NmapParseError(f"Uszkodzony lub niebezpieczny XML Nmap: {exc}") from exc

    if root.tag != "nmaprun":
        raise NmapParseError(f"Nieprawidłowy element główny XML: '{root.tag}' (oczekiwano 'nmaprun').")

    targets: list[ServiceTarget] = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        if status_el is not None and status_el.get("state") == "down":
            continue

        host_addr = _extract_host_address(host_el)

        for port_el in host_el.findall("./ports/port"):
            state_el = port_el.find("state")
            state = (state_el.get("state") if state_el is not None else "") or ""
            if state not in _OPEN_STATES:
                continue

            port_id_str = port_el.get("portid") or "0"
            try:
                port_num = int(port_id_str)
            except ValueError:
                continue
            protocol = (port_el.get("protocol") or "unknown").lower()

            service_el = port_el.find("service")
            service_name = ""
            raw_product = ""
            raw_version = ""
            extrainfo = ""
            ostype = ""
            tunnel = ""
            raw_cpes: list[str] = []

            if service_el is not None:
                service_name = _strip_ansi(service_el.get("name") or "").strip()
                raw_product = _strip_ansi(service_el.get("product") or "").strip()
                raw_version = _strip_ansi(service_el.get("version") or "").strip()
                extrainfo = _strip_ansi(service_el.get("extrainfo") or "").strip()
                ostype = _strip_ansi(service_el.get("ostype") or "").strip()
                tunnel = _strip_ansi(service_el.get("tunnel") or "").strip().lower()
                for cpe_el in service_el.findall("cpe"):
                    if cpe_el.text:
                        cleaned_cpe = _strip_ansi(cpe_el.text).strip()
                        if cleaned_cpe:
                            raw_cpes.append(cleaned_cpe)

            script_outputs: list[ScriptOutput] = []
            for script_el in port_el.findall("script"):
                script_id = _strip_ansi(script_el.get("id") or "").strip()
                raw_output = _strip_ansi(script_el.get("output") or "").strip()
                cleaned_lines = [line.strip() for line in raw_output.splitlines() if line.strip()]
                if script_id and cleaned_lines:
                    script_outputs.append(
                        ScriptOutput(script_id=script_id, output="\n".join(cleaned_lines))
                    )

            if not service_name and not raw_product and not raw_cpes and not script_outputs:
                continue

            if not service_name and not raw_product and not raw_cpes:
                service_name = "unknown"

            targets.append(
                ServiceTarget(
                    host=host_addr,
                    port=port_num,
                    protocol=protocol,
                    state=state,
                    service_name=service_name,
                    raw_product=raw_product,
                    raw_version=raw_version,
                    extrainfo=extrainfo,
                    ostype=ostype,
                    tunnel=tunnel,
                    raw_cpes=raw_cpes,
                    script_outputs=script_outputs,
                )
            )

    targets.sort(key=lambda item: (item.host, item.port, item.protocol))
    return targets
