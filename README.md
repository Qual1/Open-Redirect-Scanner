# 🔀 Open Redirect Scanner

A **Python 3** command-line security tool that tests web pages for open redirect vulnerabilities by injecting redirect payloads into URL query parameters, common redirect parameter names, and HTML forms.

---

## ✨ What It Does

* **Tests Existing Query Parameters:** Injects 19 redirect payloads into existing URL parameters and follows redirects to see if navigation lands on `evil.com`.
* **Injects Common Redirect Parameters:** Tests 30+ common redirect parameter names (such as `redirect`, `next`, `return`, `url`, `goto`, `callback`, and `dest`) even when they are not present in the URL.
* **Scans HTML Forms:** Parses forms (`<form>`) with BeautifulSoup, identifies redirect-related input names, and tests payloads via `GET` or `POST`.
* **Optional Site Crawling:** Crawls same-domain links up to a configurable `--depth` when `--crawl` is enabled.
* **Detects & Saves Findings:** Inspects redirect chains (`Location` headers) and final URLs, printing findings to the console and optionally saving them to an output file (`-o`).

---

## 🛠️ Requirements

* **🐍 Python:** Python 3
* **📦 Dependencies:** `requests`, `beautifulsoup4`, `urllib3` (plus Python standard library modules `argparse`, `sys`, `urllib.parse`, and `datetime`)

```bash
pip install -r requirements.txt
```

---

## 🚀 Usage

Scan a single URL, crawl a site for endpoints, or save results to a file:

```bash
# Scan a single URL
python3 open_redirect_scanner.py -u "http://example.com/redirect?url=/"

# Crawl and scan discovered pages
python3 open_redirect_scanner.py -u http://example.com --crawl

# Save results to a file
python3 open_redirect_scanner.py -u http://example.com --crawl -o results.txt
```

| Flag | Option | Description |
| :--- | :--- | :--- |
| 🎯 `-u` | `--url` | Target URL (for example, `http://example.com`) |
| 🕷️ `--crawl` | `--crawl` | Crawl the target domain to discover and test additional URLs |
| 📏 `--depth` | `--depth` | Maximum crawl depth (default: `2`) |
| ⏱️ `--timeout` | `--timeout` | Request timeout in seconds (default: `10.0`) |
| 💾 `-o` | `--output` | Save discovered vulnerabilities to a text file |

---

## ⚙️ How It Works

* **🧪 Payload Variations:** Uses 19 payloads—including protocol-relative URLs (`//evil.com`), backslash tricks, URL encoding (`%2F`), `@` and subdomain tricks, `javascript:`/`data:` URIs, and whitespace/fragment/query variants—on existing parameters, and tests the first 5 payloads on injected parameters and forms for speed.
* **🧭 Redirect Chain Verification:** Sends requests with `allow_redirects=True` and checks both intermediate `Location` headers and the final response URL for `evil.com`.
* **🌐 Same-Domain Crawling:** When `--crawl` is set, follows `<a>` links whose hostname matches the target domain (`netloc`).

---

## 📝 Notes

* 🔒 **Authorized Testing Only:** Only scan applications and domains that you own or have explicit permission to test.
* ⚠️ **TLS Verification Disabled:** Passes `verify=False` and suppresses `urllib3` `InsecureRequestWarning` messages during requests.
* 📄 **Output Format:** When `-o` is provided and findings exist, each vulnerability dictionary is written as a line to the specified file.