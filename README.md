# Vulnerability Scanner

This is a small learning project that performs a few common security checks:

- Scan a host for open TCP ports
- Check a web target for missing security headers
- Detect outdated Python packages in the current environment
- Generate a plain-text and JSON vulnerability report

## Requirements

- Python 3.10 or newer

## Run

```bash
python main.py 127.0.0.1
python main.py https://example.com
```

Optional arguments:

- `--ports`: Comma-separated ports to scan
- `--report`: Base name for the generated report files

## Output

The script writes:

- `vulnerability_report.json`
- `vulnerability_report.txt`

## Notes

This project is for basic vulnerability assessment practice, not for intrusive testing.