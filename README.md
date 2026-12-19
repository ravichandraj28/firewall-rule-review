# Firewall Rule Review

Review a simplified CSV inventory locally with Python 3.10+ and the standard library.
The program reads one file and writes JSON to the console. It never connects to a firewall or changes settings.

## First run on Windows

Extract the ZIP. Open the folder containing review.py, type powershell in the File Explorer address bar and press Enter.

```powershell
py review.py sample.csv
py -m unittest -v
```

Use python or python3 instead of py if that is your Python command.
Expect 5 rules reviewed and 2 flagged. Demo remote desktop permits TCP 3389 from any source.
Demo broad access permits any source, destination and port. Disabled and deny rules are validated but skipped for findings.

## Your first experiment

Copy sample.csv to practice.csv. In the Demo remote desktop row, change 0.0.0.0/0 to 192.0.2.0/24.
Run `py review.py practice.csv`. Only Demo broad access should remain flagged.
This demonstrates how the source check works. A finding is a prompt for human review.

## Input and automation

Use the exact sample header and one rule per row. Values are case insensitive.

| Field | Accepted values |
| --- | --- |
| name | Nonempty label |
| enabled | yes or no |
| action | allow or deny |
| source, destination | any, one IPv4 or IPv6 address, or a network in CIDR form with host bits zero |
| protocol | tcp, udp or any |
| port | One destination port from 1 to 65535 or any |

The checks flag unrestricted sources or destinations (including /0), all ports, and unrestricted sources with explicit TCP ports 22, 445 or 3389, including protocol any.
Use `py review.py sample.csv --fail-on-findings` for automation. Exit codes are 0 for success, 1 for findings when requested, 2 for invalid input or file errors.

This is a teaching tool. It cannot import native Sophos or FortiGate exports, evaluate rule order, NAT, zones, object groups or effective reachability, or certify compliance.
Use synthetic examples only in public. Keep real inventories and generated reports private.

## Contribute

Try adding a test for an enabled deny rule and another for a disabled allow rule.
Submit changes with synthetic data and passing tests. Include the expected and actual result for bug reports.

## License

Apache-2.0. See LICENSE.
