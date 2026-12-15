"""Flatten a Windows event XML document into a bench event.

This is a benchmark adapter for public EVTX files. It is not a Sigma
pipeline. Field names already present on the event are kept. Security
4688 stores the new process in NewProcessName; rules written for Image
do not see that field, and this module does not rename it.
"""

from __future__ import annotations

from xml.etree import ElementTree as ET

# Sysmon event ids and the Sigma category names used for those events.
# Source: Microsoft Sysmon event documentation, read 2026-12-15
# https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
_SYSMON_CATEGORY = {
    1: "process_creation",
    3: "network_connection",
    6: "driver_load",
    7: "image_load",
    8: "create_remote_thread",
    10: "process_access",
    11: "file_event",
    12: "registry_event",
    13: "registry_set",
    14: "registry_event",
    15: "create_stream_hash",
    17: "pipe_created",
    18: "pipe_created",
    22: "dns_query",
    23: "file_delete",
    26: "file_delete",
}


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(element: ET.Element, name: str) -> ET.Element | None:
    for node in element:
        if local_name(node.tag) == name:
            return node
    return None


def flatten_windows_event(xml_text: str) -> dict[str, object] | None:
    """Return a flat event plus logsource, or None when the XML is not an Event."""
    # Reject a document type declaration before the parser sees it.
    if "<!doctype" in xml_text.lower():
        return None
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    if local_name(root.tag) != "Event":
        return None
    system = _child(root, "System")
    if system is None:
        return None
    event_id = _event_id(system)
    channel = _text(_child(system, "Channel"))
    provider = _provider(system)
    fields: dict[str, object] = {}
    if event_id is not None:
        fields["EventID"] = event_id
    if channel:
        fields["Channel"] = channel
    if provider:
        fields["Provider_Name"] = provider
    data = _child(root, "EventData")
    if data is not None:
        for node in data:
            if local_name(node.tag) != "Data":
                continue
            name = node.get("Name")
            if not name:
                continue
            fields[name] = node.text or ""
    logsource = logsource_for(channel, event_id)
    timestamp = _timestamp(system)
    return {"event": fields, "logsource": logsource, "timestamp": timestamp, "channel": channel}


def logsource_for(channel: str | None, event_id: int | None) -> dict[str, str]:
    """Map a channel and event id onto Sigma logsource fields this bench can route."""
    source: dict[str, str] = {"product": "windows"}
    if channel == "Microsoft-Windows-Sysmon/Operational":
        source["service"] = "sysmon"
        if event_id is not None and event_id in _SYSMON_CATEGORY:
            source["category"] = _SYSMON_CATEGORY[event_id]
    elif channel == "Security" and event_id == 4688:
        source["service"] = "security"
        source["category"] = "process_creation"
    elif channel == "Security":
        source["service"] = "security"
    elif channel == "System":
        source["service"] = "system"
    elif channel == "Microsoft-Windows-PowerShell/Operational" and event_id in {4103, 4104}:
        source["service"] = "powershell"
        source["category"] = "ps_script"
    elif channel == "Microsoft-Windows-Windows Defender/Operational":
        source["service"] = "windefend"
    elif channel == "Microsoft-Windows-Bits-Client/Operational":
        source["service"] = "bits-client"
    return source


def _event_id(system: ET.Element) -> int | None:
    node = _child(system, "EventID")
    if node is None or not node.text or not node.text.strip().isdigit():
        return None
    return int(node.text.strip())


def _provider(system: ET.Element) -> str | None:
    node = _child(system, "Provider")
    if node is None:
        return None
    name = node.get("Name")
    return name or None


def _timestamp(system: ET.Element) -> str | None:
    node = _child(system, "TimeCreated")
    if node is None:
        return None
    value = node.get("SystemTime")
    if not value:
        return None
    return value.replace(" ", "T")


def _text(node: ET.Element | None) -> str | None:
    if node is None or node.text is None:
        return None
    stripped = node.text.strip()
    return stripped or None
