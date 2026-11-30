# ShieldCheck — URL Safety & Phishing Analyzer

A lightweight, client-side web application that inspects any URL, assigns a **1–10 safety score**, and classifies potential threats (phishing, credential harvesting, malware payloads, obfuscation, or safe links).

## Features

- **1–10 Safety Score**: Starts at `10` and deducts weighted risk penalties (`8–10` Safe, `5–7` Suspicious, `3–4` High Risk, `1–2` Critical Risk).
- **Threat Classification**: Identifies whether a link is likely **Phishing / Lookalike**, **Credential Harvesting**, **Malware / Unwanted Payload**, **Obfuscated / Redirect / Shortener Risk**, **Insecure Transport**, or **Legitimate**.
- **Heuristic & Structural Checks**:
  - Brand impersonation & typosquatting detection (Levenshtein distance + homoglyph normalization)
  - `@` userinfo authority spoofing
  - Raw IPv4 / IPv6 hosts and Punycode (`xn--`) IDN homograph checks
  - High-abuse TLDs and known URL shorteners
  - Dangerous executable/script file extensions (`.exe`, `.apk`, `.ps1`, etc.) and `javascript:` / `data:` URI schemes
  - Nested open-redirect query parameters, excessive subdomains, and high-entropy domain labels
- **Optional Live DNS Lookup**: Uses Google Public DNS-over-HTTPS (`dns.google`) when online to check A records or `NXDOMAIN` status.
- **URL Anatomy & Scan History**: Breaks down protocol, subdomain, registered domain, TLD, port, path, and query count, with recent scans saved in `localStorage`.

## Getting Started

No build step or backend server is required:

1. Clone or download this repository.
2. Open `index.html` in any modern web browser.
3. Enter a URL (or click one of the example chips) and click **Analyze URL**.

## Project Structure

- `index.html` — Application layout and UI
- `styles.css` — Dark-mode styling and responsive grid
- `analyzer.js` — URL parsing, heuristic checks, scoring, and threat classification engine
- `app.js` — UI controller, SVG gauge animation, DoH lookup, and `localStorage` history
