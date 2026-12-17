# Open Redirect Scanner

A Python 3 tool that tests web pages for open redirect vulnerabilities by injecting redirect payloads into URL parameters and HTML forms.

## Requirements

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Scan a single URL
python3 open_redirect_scanner.py -u "http://example.com/redirect?url=/"

# Crawl and scan the whole site
python3 open_redirect_scanner.py -u http://example.com --crawl

# Save results
python3 open_redirect_scanner.py -u http://example.com --crawl -o results.txt
```

| Argument | Description |
|---|---|
| `-u`, `--url` | Target URL |
| `--crawl` | Crawl and test all discovered pages |
| `--depth` | Crawl depth (default: 2) |
| `--timeout` | Request timeout in seconds |
| `-o`, `--output` | Save results to file |

## How it works

- Tests 19 redirect payloads against all URL parameters
- Also injects 30+ common redirect param names (`redirect`, `next`, `return`, `url`, `goto`, etc.) even if not present
- Detects actual redirects by following the redirect chain and checking the final URL
