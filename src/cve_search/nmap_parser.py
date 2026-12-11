"""Parser for Nmap XML (-oX) output into ServiceTarget records."""

import xml.etree.ElementTree as ET

from cve_search.models import ScriptOutput, ServiceTarget

_OPEN_STATES = {"open", "open|filtered"}


class NmapParseError(ValueError):
    """Raised when Nmap XML input is empty, malformed, or not an nmaprun document."""


def _extract_host_address(host_el: ET.Element) -> str:
    """Extract preferred IPv4/IPv6 address or fallback hostname from a <host> element."""
    addresses = host_el.findall("address")
    for preferred_type in ("ipv4", "ipv6"):
        for addr_el in addresses:
            if addr_el.get("addrtype") == preferred_type and addr_el.get("addr"):
                return addr_el.get("addr", "").strip()
    for addr_el in addresses:
        if addr_el.get("addr"):
            return addr_el.get("addr", "").strip()

    for hostname_el in host_el.findall("./hostnames/hostname"):
        name = (hostname_el.get("name") or "").strip()
        if name:
            return name
    return "unknown"


def parse_nmap_xml(xml_content: str) -> list[ServiceTarget]:
    """Parse Nmap XML string into a sorted list of open ServiceTarget instances."""
    if not xml_content or not xml_content.strip():
        raise NmapParseError("Pusty dokument XML Nmap.")

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as exc:
        raise NmapParseError(f"Uszkodzony XML Nmap: {exc}") from exc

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
            raw_cpes: list[str] = []

            if service_el is not None:
                service_name = (service_el.get("name") or "").strip()
                raw_product = (service_el.get("product") or "").strip()
                raw_version = (service_el.get("version") or "").strip()
                extrainfo = (service_el.get("extrainfo") or "").strip()
                ostype = (service_el.get("ostype") or "").strip()
                for cpe_el in service_el.findall("cpe"):
                    if cpe_el.text and cpe_el.text.strip():
                        raw_cpes.append(cpe_el.text.strip())

            script_outputs: list[ScriptOutput] = []
            for script_el in port_el.findall("script"):
                script_id = (script_el.get("id") or "").strip()
                raw_output = (script_el.get("output") or "").strip()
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
                    raw_cpes=raw_cpes,
                    script_outputs=script_outputs,
                )
            )

    targets.sort(key=lambda item: (item.host, item.port, item.protocol))
    return targets
