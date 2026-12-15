"""The EVTX flattener keeps real field names and reads default-namespace XML."""

from sigma_test_bench.windows_event import flatten_windows_event

_SYSMON = """<?xml version="1.0" encoding="utf-8"?>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon"/>
    <EventID>1</EventID>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
    <TimeCreated SystemTime="2026-12-15T12:00:00.000000Z"/>
  </System>
  <EventData>
    <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
    <Data Name="CommandLine">cmd.exe /c whoami</Data>
  </EventData>
</Event>
"""

_SECURITY = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing"/>
    <EventID>4688</EventID>
    <Channel>Security</Channel>
  </System>
  <EventData>
    <Data Name="NewProcessName">C:\\Windows\\System32\\cmd.exe</Data>
    <Data Name="CommandLine">cmd.exe /c whoami</Data>
  </EventData>
</Event>
"""


def test_sysmon_channel_is_not_lost_to_the_default_namespace() -> None:
    flat = flatten_windows_event(_SYSMON)
    assert flat is not None
    assert flat["channel"] == "Microsoft-Windows-Sysmon/Operational"
    assert flat["logsource"] == {
        "product": "windows",
        "service": "sysmon",
        "category": "process_creation",
    }
    event = flat["event"]
    assert isinstance(event, dict)
    assert event["EventID"] == 1
    assert event["CommandLine"] == "cmd.exe /c whoami"


def test_doctype_is_rejected_before_parsing(monkeypatch) -> None:
    def fail(_xml: str) -> None:
        raise AssertionError("parser was called")

    monkeypatch.setattr("sigma_test_bench.windows_event.ET.fromstring", fail)
    document = """<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<Event><System><EventID>1</EventID><Channel>Security</Channel></System></Event>
"""
    assert flatten_windows_event(document) is None
    assert flatten_windows_event(document.replace("<!DOCTYPE", "<!doctype")) is None


def test_security_4688_keeps_new_process_name() -> None:
    flat = flatten_windows_event(_SECURITY)
    assert flat is not None
    assert flat["logsource"] == {
        "product": "windows",
        "service": "security",
        "category": "process_creation",
    }
    event = flat["event"]
    assert isinstance(event, dict)
    assert event["NewProcessName"].endswith("cmd.exe")
    assert "Image" not in event
