"""Translate supported export records into a common set of event fields."""

import csv
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import NamedTuple


class RecordError(ValueError):
    def __init__(self, code, field):
        super().__init__(f"{code}: {field}")
        self.code = code
        self.field = field


class Clock(NamedTuple):
    offset: timezone | None
    syslog_year: int | None

    def utc(self, value):
        if not value:
            raise RecordError("missing_value", "timestamp")
        try:
            assumed = False
            stamp = re.fullmatch(r"([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2})", value)
            if stamp:
                if self.syslog_year is None:
                    raise RecordError("missing_context", "syslog_year")
                month, day, hour, minute, second = stamp.groups()
                months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
                dt = datetime(self.syslog_year, months.index(month) + 1,
                              int(day), int(hour), int(minute), int(second))
                assumed = True
            else:
                if not re.match(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", value):
                    raise ValueError
                dt = datetime.fromisoformat(value)
            if dt.tzinfo is None:
                if self.offset is None:
                    raise RecordError("missing_context", "assume_tz")
                dt = dt.replace(tzinfo=self.offset)
                assumed = True
            return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"), assumed
        except RecordError:
            raise
        except (ValueError, OverflowError):
            raise RecordError("invalid_value", "timestamp") from None


def parse_offset(value):
    if value.upper() in {"UTC", "Z"}:
        return timezone.utc
    match = re.fullmatch(r"([+-])([01]\d|2[0-3]):([0-5]\d)", value)
    if not match:
        raise ValueError("expected UTC or a fixed offset such as +07:00")
    sign, hours, minutes = match.groups()
    delta = timedelta(hours=int(hours), minutes=int(minutes))
    return timezone(delta if sign == "+" else -delta)


def mapping(value):
    return value if isinstance(value, dict) else {}


def scalar(value):
    if type(value) not in (str, int):
        return ""
    value = str(value).strip()
    return "" if value == "-" else value


def get(record, *names):
    for name in names:
        value = scalar(record.get(name))
        if value:
            return value
    return ""


def suricata(record):
    if not isinstance(record, dict) or "event_type" not in record:
        raise RecordError("unknown_schema", "record")
    event_type = get(record, "event_type").lower()
    if not event_type:
        raise RecordError("missing_value", "event_type")
    alert = mapping(record.get("alert"))
    return {
        "timestamp": get(record, "timestamp"),
        "host": get(record, "host", "hostname", "sensor"),
        "direction": get(record, "direction").lower(),
        "src_ip": get(record, "src_ip"), "src_port": get(record, "src_port"),
        "dest_ip": get(record, "dest_ip"), "dest_port": get(record, "dest_port"),
        "protocol": get(record, "proto").lower(), "event_type": event_type,
        "signature": get(alert, "signature"), "event_id": get(alert, "signature_id"),
        "action": get(alert, "action").lower(),
    }


WINDOWS_TYPES = {
    "4624": "authentication_success", "4625": "authentication_failure",
    "4768": "kerberos_tgt_request", "4769": "kerberos_service_ticket_request",
}


def windows(record):
    if not isinstance(record, dict):
        raise RecordError("unknown_schema", "record")
    wrapped = mapping(mapping(record.get("data")).get("win"))
    root = {key.casefold(): value for key, value in (wrapped or record).items()}
    system = {key.casefold(): value for key, value in mapping(root.get("system")).items()}
    data = {key.casefold(): value for key, value in mapping(root.get("eventdata")).items()}
    fields = {**root, **system, **data}
    identifiers = ("eventid", "event_id", "id", "event id")
    if not any(key in root or key in system for key in identifiers):
        raise RecordError("unknown_schema", "record")
    event_id = get({**root, **system}, *identifiers)
    if not event_id:
        raise RecordError("missing_value", "event_id")
    if not re.fullmatch(r"[0-9]{1,5}", event_id) or int(event_id) > 65535:
        raise RecordError("invalid_value", "event_id")
    event_id = str(int(event_id))
    time_created = {key.casefold(): value for key, value in
                    mapping(system.get("timecreated", root.get("timecreated"))).items()}
    src_ip = get(fields, "ipaddress", "src_ip", "sourceip", "source network address")
    logon_type = get(fields, "logontype", "logon_type")
    return {
        "timestamp": (get(system, "systemtime") or get(time_created, "systemtime")
                      or get(root, "timecreated", "timestamp", "time_created", "time created")),
        "host": get({**root, **system}, "computer", "machinename", "host", "hostname"),
        "event_type": WINDOWS_TYPES.get(event_id, "windows_event"),
        "event_id": event_id,
        "src_ip": src_ip,
        "src_port": get(fields, "ipport", "src_port", "source port"),
        "dest_ip": get(fields, "dest_ip"), "dest_port": get(fields, "dest_port"),
        "direction": "in" if logon_type in {"3", "10"} else "",
        "match_confidence": "low" if event_id not in WINDOWS_TYPES else "high",
    }


SYSLOG_5424 = re.compile(
    r"^(?:<\d{1,3}>)?1\s+(?P<timestamp>\S+)\s+(?P<host>\S+)\s+"
    r"(?P<app>\S+)\s+\S+\s+\S+\s+(?:-|\[(?:\\.|[^\]\\])*\](?:\[(?:\\.|[^\]\\])*\])*)"
    r"(?:\s+(?P<message>.*))?$"
)
SYSLOG_TEXT = re.compile(
    r"^(?:<\d{1,3}>)?(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}"
    r"|\d{4}-\d{2}-\d{2}[T ]\S+|-)\s+"
    r"(?:(?P<host>\S+)\s+)?(?P<app>[\w./@-]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)
SSH_AUTH = re.compile(
    r"^(?P<result>Accepted|Failed|Invalid user)\b.*?\bfrom\s+(?P<ip>\S+)"
    r"(?:\s+port\s+(?P<port>\S+))?"
)
SSH_TRANSPORT = re.compile(r"^(?:Connection closed by|Disconnected from)\b.*?\s((?:[0-9a-fA-F.:]+)) port (\S+)")


def syslog(line):
    match = SYSLOG_5424.fullmatch(line) or SYSLOG_TEXT.fullmatch(line)
    if not match:
        if line.startswith("filterlog:"):
            raise RecordError("missing_value", "timestamp")
        raise RecordError("unknown_schema", "syslog_header")
    return {key: scalar(value) for key, value in match.groupdict().items()}


def linux(line):
    header = syslog(line)
    message, app = header["message"], header["app"]
    event = {"timestamp": header["timestamp"], "host": header["host"],
             "event_type": "syslog", "signature": app, "match_confidence": "low"}
    if app in {"sshd", "sshd-session", "sshd-auth"}:
        match = SSH_AUTH.match(message)
        if match:
            event.update(event_type=("authentication_success" if match["result"] == "Accepted"
                                     else "authentication_failure"),
                         signature="ssh_authentication", src_ip=match["ip"],
                         src_port=match["port"] or "", direction="in",
                         protocol="tcp", match_confidence="high")
        else:
            transport = SSH_TRANSPORT.match(message)
            if transport:
                event.update(event_type="ssh_disconnect", src_ip=transport[1],
                             src_port=transport[2], direction="in", protocol="tcp",
                             match_confidence="high")
    if "authentication failure" in message and "pam_" in message and event["event_type"] == "syslog":
        remote = re.search(r"(?:^|\s)rhost=(\S+)", message)
        event.update(event_type="authentication_failure", signature="pam_authentication",
                     src_ip=remote[1] if remote else "", match_confidence="medium")
    return event


def pfsense(line):
    header = syslog(line)
    if header["app"] != "filterlog":
        raise RecordError("unknown_schema", "syslog_app")
    try:
        row = next(csv.reader([header["message"]], strict=True))
        version = row[8]
        if version == "4":
            protocol_field, address_field = 16, 18
        elif version == "6":
            protocol_field, address_field = 12, 15
        else:
            raise RecordError("unknown_schema", "ip_version")
        action, direction = row[6].lower(), row[7].lower()
        protocol = row[protocol_field].lower()
        src_ip, dest_ip = row[address_field], row[address_field + 1]
        src_port, dest_port = "", ""
        if protocol in {"tcp", "udp", "sctp"}:
            src_port, dest_port = (row[address_field + 2:address_field + 4] + ["", ""])[:2]
        return {
            "timestamp": header["timestamp"], "host": header["host"],
            "direction": direction, "action": action, "protocol": protocol,
            "src_ip": src_ip, "dest_ip": dest_ip, "src_port": src_port, "dest_port": dest_port,
            "event_type": {"block": "firewall_block", "pass": "firewall_pass"}.get(action, "firewall"),
            "signature": "filterlog", "event_id": scalar(row[3]),
        }
    except (IndexError, csv.Error):
        raise RecordError("malformed_csv", "filterlog") from None


PARSERS = {"suricata": suricata, "windows": windows, "linux": linux, "pfsense": pfsense}


def normalize(source, record, clock):
    event = PARSERS[source](record)
    event["timestamp"], assumed = clock.utc(event["timestamp"])
    confidence = event.get("match_confidence", "high")
    issues = []
    if assumed:
        issues.append(("assumed_timestamp_context", "timestamp"))
    required = {"host", "direction"}
    if source == "pfsense":
        required.update({"src_ip", "dest_ip", "action", "protocol", "event_id"})
    if source == "suricata" and event["event_type"] == "alert":
        required.update({"src_ip", "dest_ip", "event_id", "signature"})
    if event.get("protocol") in {"tcp", "udp", "sctp"} and source in {"suricata", "pfsense"}:
        required.update({"src_port", "dest_port"})
    for field in sorted(required):
        if not event.get(field):
            issues.append(("missing_value", field))
    for field in ("src_ip", "dest_ip"):
        if event.get(field):
            try:
                event[field] = str(ipaddress.ip_address(event[field]))
            except ValueError:
                event[field] = ""
                issues.append(("invalid_value", field))
    for field in ("src_port", "dest_port"):
        value = event.get(field)
        if value:
            if re.fullmatch(r"[0-9]{1,5}", value) and int(value) <= 65535:
                event[field] = int(value)
            else:
                event[field] = ""
                issues.append(("invalid_value", field))
    if issues and confidence == "high":
        confidence = "medium"
    event.update(source=source, match_confidence=confidence)
    return event, issues
