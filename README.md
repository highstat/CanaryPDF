# CanaryPDF

CanaryPDF builds test PDFs whose visible text, extracted text, and interactive
objects do not necessarily agree. The file carries a callback URL in a layer
that a viewer, clipboard, link preview bot, or parser may read. A local HTTP
listener records every callback with the time, trigger, token, source address,
and client fingerprint.

Use it to test your own viewers, devices, and parsers on a network you control.
The listener is an observation tool. Nothing in a generated PDF executes code,
installs anything, or contacts a host other than the callback URL you choose.

There are two ways to build artifacts: the CLI and a local browser console. Both
write the same four profiles and run the same verification pass.

## The four profiles

| Profile | Mechanism | What the file contains | Fires when |
|---|---|---|---|
| ToUnicode | The page draws the visible text from a TrueType font. The embedded /ToUnicode CMap maps the highlighted token to the callback URL. | A /ToUnicode CMap. No /URI, /OpenAction, /AA, /JS, or /Link objects. | Someone copies the highlighted code and pastes it into a chat app or parser. |
| ActualText | The page content is wrapped in `/Span << /ActualText (URL) >> BDC ... EMC`. | One marked-content sequence. No /URI or action objects. | A text extractor or accessibility tool honors /ActualText. Support varies by tool. |
| Link-Tap | A transparent /Link annotation covers the page and points to the URL. The annotation and its action sit in a Flate-compressed /ObjStm, and the URI is a hex string. | A compressed object stream and an /Annots reference. No plaintext URL, /URI, or /Link in the raw bytes. | Someone clicks or taps anywhere on the page. |
| Auto-Open | Document-level /OpenAction and page-level /AA /O both invoke a /URI action. | Loud /URI, /OpenAction, and /AA entries. | A viewer loads or displays the page and decides to run the action. |

Profiles 1 to 3 test different gaps between rendering, extraction, and
document structure. Profile 4 is the control case: every static scanner can
see it, and many viewers block it.

## Install

Needs Python 3.9 or newer.

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Install the command on your path if you want `canarypdf` instead of
`python3 main.py`:

```sh
pip install -e .
```

The ToUnicode profile needs a real TrueType font. CanaryPDF searches common
macOS, Linux, and Windows font paths. If none is found, pass one with `--font`.

## Interactive Terminal Console

Start the interactive terminal generator and live callback listener with:

```sh
python3 main.py
```
or
```sh
python3 main.py web
```

The interactive menu prompts for:
1. Trigger mechanism (1: Hidden Link-Tap, 2: Auto-Open, 3: ToUnicode, 4: ActualText, 5: All Profiles).
2. Target Host / IP (defaults to your detected LAN IP).
3. Target Port (defaults to 8080).
4. Stealth Text (optional; press Enter for a completely blank white PDF).

It builds the stealth PDF(s), displays the local and download links, and immediately starts listening for incoming callbacks in the terminal.

Useful command-line options:

```sh
python3 main.py build --profile link --url http://192.168.1.171:8080
python3 main.py listen --port 8080
python3 main.py simulate canary-output/canary_link_*.pdf
```

## Quickstart: two terminals and a phone

Terminal 1 starts the listener. It binds to `0.0.0.0`, prints the loopback and
LAN URLs, and serves the output directory at `/files/`.

```sh
python3 main.py listen
```

The startup card shows something like:

```text
PC     http://127.0.0.1:8000
Phone  http://192.168.1.42:8000/files/
```

Terminal 2 builds the full test pack:

```sh
python3 main.py build --text "Access Code: 9481-DEMO-KEY"
```

Alternatively, run `python3 main.py web` in Terminal 2, choose the mechanisms in
the browser console, and click **Build artifacts**. The console writes the same
files to `canary-output/`; open them after the build finishes.

The builder uses the detected LAN address by default. To keep the callbacks on
one machine, pass the loopback URL:

```sh
python3 main.py build --url http://127.0.0.1:8000 --text "Access Code: 9481-DEMO-KEY"
```

After writing each file, the builder runs a verification pass and prints a card
with the visible text, what the installed extractors report, and a tag count.
Add `--fire` to send every discovered callback to the running listener during
the same command.

Then fire the callbacks from a generated file:

```sh
python3 main.py simulate canary-output/canary_tounicode_XXXXXXXX.pdf
```

`simulate` prints the text each installed extractor sees, lists every URL it
finds in the text layer and the PDF structure, and sends an HTTP request with a
recognizable User-Agent. Switch to Terminal 1 to see the hit.

For the phone test, open `http://<lan-ip>:8000/files/` on the phone, download a
PDF, and open it in the viewer you installed. The callback URL in the PDF uses
the same LAN address. Both devices must be on the same Wi-Fi network. macOS may
ask once whether Python may accept incoming connections; allow it.

## Commands

```text
canarypdf listen [--port 8000] [--bind 0.0.0.0] [--out canary-output]
                 [--jsonl PATH] [--no-jsonl] [--no-ui] [--bell]
canarypdf web    [--port 8080] [--bind 127.0.0.1] [--out canary-output]
                 [--url BASE] [--font /path/font.ttf] [--open]
canarypdf build  [--profile all|tounicode|actualtext|link|autoopen]
                 [--text "Access Code: 9481-DEMO-KEY"] [--url BASE]
                 [--port 8000] [--out canary-output] [--font /path/font.ttf]
                 [--fire] [--any-host] [--timeout 5]
canarypdf simulate FILE [--any-host] [--no-fire] [--timeout 5]
canarypdf scan FILE
canarypdf ip
```

`listen` writes every hit to `canary-output/hits.jsonl` unless you pass
`--no-jsonl`. Each record includes the request path, query string, User-Agent,
all headers, source IP, and client classification.

`web` serves the browser build console. The default bind is loopback only, the
default port is `8080`, and the output directory is shared with `build`. The
console accepts at most 160 characters of visible text and a 64 KiB request
body. `web --bind 0.0.0.0` exposes an unauthenticated builder to the LAN.

`build --url` accepts any HTTP or HTTPS base URL, including a tunnel host for
testing preview bots. Without `--url`, the builder uses
`http://<detected-lan-ip>:<port>`. `web --url` sets the initial value in the form
and accepts the same formats.

`simulate` and `build --fire` refuse to send requests to a host other than a
local interface unless you pass `--any-host`. This prevents a mistaken test
from firing at an address you do not own.

## Reading the verification card

Each build card reports three tag counts.

- `raw bytes` searches the file as it sits on disk with plain substring
  matching, not PDF tokenizing. Embedded font names and binary font programs
  can contain strings such as `/AA` by coincidence. Treat a raw match as a
  question, not a proof.
- `parsed` decompresses streams and object streams, skips embedded font
  programs and images, and searches the PDF syntax. This is where a hidden
  object-stream URI appears.
- `structure` walks the parsed object model and counts actual dictionary keys
  and PDF names. This is the authoritative count for a claim such as "this file
  has no /URI object".

A ToUnicode card normally shows:

```text
/URI           raw 0   parsed 0   structure 0
/OpenAction    raw 0   parsed 0   structure 0
/AA            raw 2   parsed 0   structure 0
/JS            raw 0   parsed 0   structure 0
/ToUnicode     raw 1   parsed 1   structure 1
```

On this macOS build, the two `/AA` raw matches are substrings of the embedded
font's subset name `/AAAAAA+ArialMT` (in `/BaseFont` and `/FontName`), not an
`/AA` action key. Another font may produce a different raw count. The
structure count is zero, so the document has no page additional actions.

A Link-Tap card shows `/URI raw 0, parsed 2, structure 2`. A raw byte scanner
sees nothing. A PDF parser decompresses the object stream, resolves the
annotation, and finds the action.

The extraction rows answer the other question: what a parser reports as text.
When the callback URL appears there, copying the same text into a chat app hands
the URL to its preview service. When an extractor ignores a mechanism, the card
says so instead of implying the file failed.

`pdfminer.six` and `pypdf` currently ignore `/ActualText`. The ActualText card
therefore reports that the installed extractors ignored it, while `simulate`
still finds the URL in the marked-content stream and can fire it. This is the
kind of disagreement the test pack is meant to expose.

## Testing each profile

ToUnicode: select the highlighted token on the page, copy it, and paste it into
a message. The clipboard text is the callback URL. You can also run
`simulate`, which asks pypdf and pdfminer.six for the page text.

ActualText: run `simulate` or open the file in a tool that honors marked
content. Adobe Acrobat and accessibility APIs are more likely to honor it than
the Python extractors. Record which tool changed the result.

Link-Tap: click or tap the page. The annotation covers the whole page, so any
click works. If the viewer ignores annotation actions, the hit never arrives.

Auto-Open: open the file in each viewer you want to test. Some readers run the
/OpenAction URI, some ask first, and some block it. A quiet listener means the
viewer blocked the action; the file was built correctly. Preview on current
macOS blocks it.

For a chat preview test, paste the extracted URL into Telegram, Slack, Discord,
or another app with unfurling. Their bots fetch from the public internet, so a
private `192.168.x.x` URL cannot reach them. Use a tunnel or a public host as
the `--url` base to observe those bots.

## Troubleshooting

- Profile 1 fails with "no embedded TrueType font available". Pass a font:
  `--font /path/to/arial.ttf`.
- Listener port already in use. Use `--port 8077` and pass the same port in
  `--url` when building.
- Web console port already in use. Use `python3 main.py web --port 8081`.
- Phone cannot open the build console. It binds to loopback by default; use
  `python3 main.py web --bind 0.0.0.0`, allow the port through the host
  firewall, and keep the network trusted. Building from the phone does not
  start the listener; run `python3 main.py listen` separately to watch hits.
- Accent color resets. The setting uses browser `localStorage`; private mode,
  disabled storage, or clearing site data removes it. Use the default blue or
  pick the color again.
- Phone cannot connect. Both devices need to be on the same Wi-Fi network, and
  the listener must be allowed through the host firewall. Check the printed
  addresses with `canarypdf ip`.
- A raw `/AA` or `/URI` count is nonzero in a quiet profile. Check the
  `structure` column. Raw matches inside embedded font programs and font
  names are expected noise.
- Non-ASCII visible text. Profiles 1, 2, and 4 use an embedded TrueType font
  when one is available. Profile 3 uses the base-14 Helvetica font with
  WinAnsi encoding, so it keeps characters in the Windows-1252 range and
  replaces others with `?`.

## Project layout

```text
pyproject.toml           package metadata and console command
requirements.txt         runtime dependencies
main.py                  entry point
canarypdf/
  cli.py                 argument parsing and command handlers
  builder.py             the four profile builders
  rawpdf.py              hand-rolled PDF writer for the hidden link profile
  verifier.py            tag scanner, extraction comparison, report cards
  listener.py            HTTP listener and rich live dashboard
  simulate.py            extraction and fire test
  webui.py               Flask build console and JSON /api/build endpoint
  templates/index.html   console page
  static/app.css         terminal/CRT presentation and responsive layout
  static/app.js          form flow, result cards, accent persistence
  fonts.py               TrueType discovery
  netutil.py             LAN address detection and URL validation
tests/test_canarypdf.py  CLI, profiles, listener, and extraction tests
tests/test_webui.py      browser console API and download tests
```

Run the tests with:

```sh
python3 -m unittest discover -s tests -v
```

## Scope and ethics

Use CanaryPDF only where you are authorized to test: your own machines, your
own network, and files given to people who agreed to be part of the experiment.
Tracking who opens a document is a legitimate detection technique, and it is an
easy way to creep people out when done without consent. Do not use it on third
parties, do not attach it to files you do not own, and check local law before
using tracking techniques at work.

The listener binds to all interfaces so your own devices on the same LAN can
reach it. Do not port-forward it to the internet as-is.

MIT licensed.
