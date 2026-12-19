"""Review a simplified firewall inventory offline."""
import argparse
import csv
import ipaddress
import json
import sys

FIELDS = ["name", "enabled", "action", "source", "destination", "protocol", "port"]


def unrestricted(value):
    return value == "any" or ipaddress.ip_network(value).prefixlen == 0


def check(row):
    name, enabled, action, source, destination, protocol, port = [
        s.strip().lower() for s in row
    ]
    if not name or enabled not in ("yes", "no") or action not in ("allow", "deny"):
        raise ValueError("check name, enabled and action")
    if protocol not in ("tcp", "udp", "any"):
        raise ValueError("expected tcp, udp or any")
    if port != "any" and not (port.isascii() and port.isdecimal() and 1 <= int(port) <= 65535):
        raise ValueError("expected any or a port from 1 to 65535")
    wide_source = unrestricted(source)
    wide_destination = unrestricted(destination)
    if enabled == "no" or action == "deny":
        return []
    flags = []
    if wide_source:
        flags.append("Any source")
    if wide_destination:
        flags.append("Any destination")
    if port == "any":
        flags.append("All ports")
    elif wide_source and protocol in ("tcp", "any") and int(port) in (22, 445, 3389):
        flags.append("Listed TCP service from any source")
    return flags


def review(stream):
    reader = csv.reader(stream, strict=True)
    if next(reader, None) != FIELDS:
        raise ValueError("use the exact sample.csv header")
    findings = []
    count = 0
    for row in reader:
        if not row:
            continue
        count += 1
        try:
            flags = check(row)
        except ValueError as error:
            raise ValueError(f"line {reader.line_num}: {error}") from error
        if flags:
            findings.append(dict(line=reader.line_num, name=row[0], flags=flags))
    if not count:
        raise ValueError("no rules supplied")
    return dict(reviewed=count, flagged=len(findings), findings=findings)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory")
    parser.add_argument("--fail-on-findings", action="store_true")
    args = parser.parse_args()
    try:
        with open(args.inventory, encoding="utf-8-sig", newline="") as stream:
            report = review(stream)
    except (ValueError, csv.Error, OSError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))
    return int(args.fail_on_findings and bool(report["flagged"]))


if __name__ == "__main__":
    sys.exit(main())
