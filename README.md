# ShadowTrace

Real-time Threat Intelligence platform built with **Express (Node.js)** and **React (Vite)**.

## Features

- **Unified IOC Reputation Search**: Scan IPv4 addresses, domains, URLs, and MD5/SHA1/SHA256 hashes (including defanged forms such as `1[.]1[.]1[.]1` or `hxxps://`).
- **Bring Your Own Open API Keys**: Per-user `Open API Key 1 / Key 2` slots with automatic engine detection and strict per-user cache isolation.
- **Document & Spreadsheet Extraction**: Upload `.csv`, `.tsv`, `.xlsx`, `.xls`, `.docx`, `.pdf`, `.txt`, `.log`, or `.json` files (up to 300 IOCs per batch).
- **Spreadsheet Results Workspace**: Filter by country, score, or ISP/owner, select rows/ranges, copy TSV/IOCs, and export sanitized CSV or Excel workbooks.
- **Persistent SSO & Auth**: Phone number OTP (with country code), Google OAuth, and Continue as Guest mode (with zero saved profile or saved API keys for guests).
- **Cross-Platform Desktop Hover Lookup (`Ctrl+Alt+X`)**: Optional Python helper in `static/shadowtrace_agent.py` supporting Windows, macOS, and Linux.

## Directory Structure

```text
ShadowTrace/
├── server/                 # Express API, Supabase auth, IOC extractor & reputation engine
│   ├── config.js
│   ├── index.js
│   ├── iocExtractor.js
│   ├── reputation.js
│   └── session.js
├── client/                 # React + Vite frontend
│   ├── src/
│   │   ├── components/
│   │   ├── lib/
│   │   └── styles/
│   ├── index.html
│   └── vite.config.js
├── static/                 # Standalone assets & cross-OS desktop hover helper
│   ├── shadowtrace-logo.svg
│   └── shadowtrace_agent.py
├── agent-requirements.txt
├── package.json
├── .env.example
└── README.md
```

## Setup & Running

1. Copy `.env.example` to `.env` and set `SECRET_KEY`, `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, and `SUPABASE_SECRET_KEY`.
2. Install dependencies:
   ```bash
   npm install
   npm --prefix client install
   ```
3. Build the React frontend and start the Express server:
   ```bash
   npm run build
   npm start
   ```
   For development with Vite hot-reload alongside Express:
   ```bash
   npm run dev
   ```
4. The app runs on `http://127.0.0.1:7860` by default.

## Desktop Hover Helper (Optional)

Install dependencies on your workstation:
```bash
pip install -r agent-requirements.txt
python static/shadowtrace_agent.py
```
Then pair with the one-time token generated inside the ShadowTrace dashboard and press `Ctrl+Alt+X` (or `Ctrl+Shift+X`) over any selected or hovered IP, domain, URL, or hash.
