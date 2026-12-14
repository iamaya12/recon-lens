# Recon Lens

Recon Lens is a beginner-friendly local web interface for **authorized** passive reconnaissance. You enter one domain or IP address, confirm that you have permission, and the app shows public information:

- DNS records
- WHOIS / RDAP registration data
- HTTP headers from the public homepage
- Technologies named in public headers or page markup
- A plain-language explanation of those results

It does **not** perform password attacks, exploitation, port scanning, or lookups against sites you have not confirmed you are allowed to review.

## Requirements

- Python 3.10 or newer
- An internet connection, so the app can query public DNS, registration data, and the target homepage

No extra Python packages are required.

## Run the tool

### Windows

1. Open a terminal in this folder.
2. Start the app:

```bat
python app.py
```

You can also double-click `start.bat`.

3. Open [http://127.0.0.1:8765](http://127.0.0.1:8765) in your browser.

### macOS or Linux

```bash
python3 app.py
```

Then open [http://127.0.0.1:8765](http://127.0.0.1:8765).

To use a different local port:

```bash
set RECON_LENS_PORT=9000
python app.py
```

On macOS or Linux, use `export RECON_LENS_PORT=9000` instead of `set`.

## How to use it

1. Read the permission warning.
2. Enter a domain such as `example.com`, or an IP address such as `93.184.216.34`.
3. Check the box confirming that you own the target or have permission to review it.
4. Choose **Look up**.
5. Read the summary, then the DNS, WHOIS, HTTP header, and technology sections.

The lookup is refused until the permission box is checked.

## Optional AI summary

By default, Recon Lens writes the beginner-friendly summary with its built-in guide.

To have an OpenAI-compatible model write that summary, copy `.env.example` to `.env` and set:

```env
RECON_LENS_API_KEY=your-key-here
RECON_LENS_API_BASE=https://api.openai.com/v1
RECON_LENS_MODEL=gpt-4o-mini
```

Restart the app after saving `.env`. If the model request fails, the built-in guide is used instead.

## What the app requests

For the single target you enter, Recon Lens may:

- Ask a public DNS resolver for common records
- Ask public RDAP or WHOIS services for registration data
- Request the target homepage over HTTPS or HTTP
- Request `/robots.txt` on that same site

Redirects are followed only when they stay on the same site name. Cookie values are hidden in the results.

## Safety notes

- Use this only on systems you own or are authorized to review.
- The server listens on `127.0.0.1` only, so it is reachable from this computer.
- Results are public observations. Missing headers or unfamiliar records are starting points for learning, not proof of a vulnerability.
- Stop the server with `Ctrl+C`.

## Troubleshooting

- **`python` is not recognized:** install Python 3.10 or newer and reopen the terminal. On Windows, the installer option “Add python.exe to PATH” makes the `python` command available.
- **The page does not load:** confirm the terminal still shows `Recon Lens is running at http://127.0.0.1:8765`.
- **A lookup returns little data:** some hosts publish few DNS or registration fields, and some websites refuse automated homepage requests.
- **Port already in use:** set `RECON_LENS_PORT` to another number and start the app again.

## Project layout

```text
app.py              Local web server
recon/              DNS, WHOIS, HTTP, technology, and explanation helpers
static/             Web interface
start.bat           Windows launcher
requirements.txt    Notes that no third-party packages are needed
```
