# SurgicalFS MCP Server

A filesystem server for AI assistants that puts only what is needed into the
conversation. SurgicalFS speaks the [Model Context Protocol](https://modelcontextprotocol.io)
(MCP), so any MCP app — desktop assistants, code editors, command-line agents, web-based
AI apps — can use it to read, search, edit and inspect files on your computer.

**Version 0.7.1** · **50 tools** · single Rust binary · developed and tested on
Windows; also builds and passes its tests on Linux; not yet built on macOS · MIT
licence

---

## Why SurgicalFS

Every byte a tool returns becomes tokens in the AI model's context: it costs money, it
takes time, and it pushes earlier parts of the conversation out. A typical filesystem
server reads whole files, rewrites whole files to change one line, and returns
everything a search finds. SurgicalFS is built around one rule: **never put bytes into
the conversation that do not need to be there.**

- **Read only what you need.** Read a file's size and line count before reading it,
  then the first lines, the last lines or an exact line range.
- **Edit without echoing.** Edit tools change the file on disk and return a short
  summary (how many changes, on which lines) — never the file.
- **Choose how much a search returns.** Full matches with context, just file and line
  numbers, or just counts.
- **Structured files, piece by piece.** Query JSON with JSONPath, filter CSV rows, read a
  spreadsheet range, a PDF page range, a slide range, or one picture from a slide deck.
- **Pictures at the size you need.** Images are shrunk to 1024 pixels by default, and a
  crop lets the model zoom into one region at full detail instead of paying for the
  whole picture at high resolution.
- **A hard ceiling on every reply.** A server-side response budget (200 lines / 32 KB
  by default) caps every text reply, so one careless call cannot flood the conversation.
- **Pay only for the tools you use.** Each tool description costs tokens in every
  conversation. Switch off categories you do not need.
- **Copy without the round trip.** `file_copy` and `file_write_stream` move content on
  disk; it never passes through the conversation.

Example: reading 20 lines of a 200-line file with `file_head` returns about 100 tokens;
reading the whole file returns about 800.

### How it compares

Rough estimates; tool-description sizes vary by client.

| Server | Tools | Tool descriptions (est. tokens) | Partial reads | Structured formats | Response budget |
|--------|-------|--------------------------------|---------------|-------------------|-----------------|
| Reference MCP filesystem server | 14 | ~1,500 | No | No | No |
| SurgicalFS, all tools | 50 | ~15,000 | Yes | JSON, CSV, XLSX, PDF, DOCX, PPTX, images | Yes |
| SurgicalFS, core tools only | 21 | ~7,000 | Yes | No | Yes |

SurgicalFS costs more up front in tool descriptions and recovers it on the first few
reads. The dashboard's Usage tab shows what the tool list and the tool results actually
cost on your setup.

---

## Contents

- [Install](#install)
- [Connect an MCP app](#connect-an-mcp-app)
- [Tools](#tools)
- [Saving tokens: which tool to use](#saving-tokens-which-tool-to-use)
- [Configuration](#configuration)
- [File size limits](#file-size-limits)
- [Remote access](#remote-access)
- [The dashboard](#the-dashboard)
- [Security model](#security-model)
- [Upgrading from 0.7.0](#upgrading-from-070)
- [Upgrading from 0.6](#upgrading-from-06)
- [Development](#development)
- [Version history](#version-history)
- [Roadmap](#roadmap)

---

## Install

You need a stable [Rust toolchain](https://rustup.rs/).

```bash
cargo build --release
```

On Windows the repository builds for the GNU target by default:
`target\x86_64-pc-windows-gnu\release\surgicalfs-mcp.exe`. On Linux, name the
target, because the repository's default is the Windows one:
`cargo build --release --target x86_64-unknown-linux-gnu`. The binary is
`target/x86_64-unknown-linux-gnu/release/surgicalfs-mcp`. macOS has not been tried yet
(see [Known limitations](#known-limitations)).

Optional: put [ripgrep](https://github.com/BurntSushi/ripgrep) (`rg`) on your `PATH` or
next to the SurgicalFS binary. Searches use it when it is there and fall back to a
slower built-in search when it is not.

### Minimal configuration

Create `surgicalfs.toml` with the folders the server may touch:

```toml
[security]
allowed_directories = ["C:\\path\\to\\projects"]   # or ["/home/you/projects"]
```

The server never reads or writes outside these folders. Every other setting has a
default — see [Configuration](#configuration) and the commented
[`surgicalfs.toml.example`](surgicalfs.toml.example). `configure.html` (open it in a
browser) builds a configuration file and app snippets for you.

You can also skip the file and pass folders on the command line:
`surgicalfs-mcp /home/you/projects`.

---

## Connect an MCP app

Most MCP apps start a local server themselves and talk to it over standard
input/output ("stdio"). You tell the app the path to the binary and, optionally, the
configuration file. The pattern is the same everywhere:

```json
{
  "mcpServers": {
    "surgicalfs": {
      "command": "/path/to/surgicalfs-mcp",
      "args": ["--config", "/path/to/surgicalfs.toml"]
    }
  }
}
```

Where that goes depends on the app. Some examples:

| App | Where |
|-----|-------|
| Claude Desktop | `claude_desktop_config.json` (Windows `%APPDATA%\Claude\`, macOS `~/Library/Application Support/Claude/`), `mcpServers` as above |
| Claude Code | `claude mcp add surgicalfs -- /path/to/surgicalfs-mcp --config /path/to/surgicalfs.toml` |
| Cursor | Settings → MCP, or `.cursor/mcp.json`, `mcpServers` as above |
| VS Code | `.vscode/mcp.json`: `{"servers": {"surgicalfs": {"command": "...", "args": [...]}}}` |
| Windsurf | `~/.windsurf/mcp.json`, `mcpServers` as above |
| Zed | settings → `context_servers`: `{"surgicalfs": {"command": {"path": "...", "args": [...]}}}` |

Check your app's own MCP documentation for the current location. Web-based AI apps
cannot start a program on your computer; for those, run SurgicalFS as an HTTP server
and connect over the internet — see [Remote access](#remote-access).

### Command-line flags

| Flag | Meaning |
|------|---------|
| `--config <path>` | Configuration file. Without it, the server uses folders given as arguments, then looks for `surgicalfs.toml` next to the binary, then in your user configuration folder. |
| `--read-only` | Switch off every tool that changes files. Wins over every other setting. |
| `--transport stdio\|http` | How apps connect (default `stdio`). Overrides `[server] transport`. |
| `--bind <address:port>` | HTTP address for `/mcp` (default `127.0.0.1:8787`). Overrides `[server] bind`. |
| `--idle-timeout-secs <n>` | stdio only: exit after *n* idle seconds (default 0 = never). For old gateway setups. |
| `--log-level <level>` | `error`, `warn`, `info` (default), `debug`, `trace`. `RUST_LOG` overrides it. |
| `<folder> ...` | Allowed folders, when there is no configuration file. |

---

## Tools

50 tools in 11 categories. Every tool checks the path against your allowed folders
before it touches the disk. Tools marked ✎ change files and are switched off by
`--read-only`.

### inspect (4)

| Tool | What it returns |
|------|-----------------|
| `file_info` | Size, line count, encoding and timestamps — no content. Use it before reading an unknown file. |
| `file_head` | The first N lines (default 50) and whether there is more. |
| `file_tail` | The last N lines (default 50) and the line number they start at. |
| `file_read_lines` | An exact line range (1-based, inclusive; at most `max_read_lines`, default 500). |

### search (3)

| Tool | What it returns |
|------|-----------------|
| `file_search` | Matches across files and folders (ripgrep). `return_mode`: `full` (lines with context), `lines` (file and line numbers only), `count` (matches per file only). Pages with `offset` + `max_results`. |
| `file_grep` | Line numbers of matches in one file — the cheapest way to find something in a known file. `include_content=true` adds the matching lines. |
| `file_search_replace_preview` | What a find-and-replace would change, line by line, without changing the file. |

### mutate (5) ✎

| Tool | What it returns |
|------|-----------------|
| `file_replace` | Find and replace (text or regex, across lines). Returns the number of changes and their line numbers. |
| `file_insert` | Insert at a line number, before or after a pattern, or at the start or end. Returns the inserted line numbers. `expected_content` guards against editing a line that changed. |
| `file_append` | Append text to the end of a file. |
| `file_patch_lines` | Replace a line range. `expected_content` guards against stale edits. |
| `file_batch_edit` | Several edits to one file in one atomic call; `dry_run` previews them. Use it for three or more changes. |

### json (2)

| Tool | What it returns |
|------|-----------------|
| `json_query` | Only the nodes matching a JSONPath expression (RFC 9535). |
| `json_mutate` ✎ | Set, delete, insert or append at JSONPath locations. Returns the results, not the document. |

### csv (4)

| Tool | What it returns |
|------|-----------------|
| `csv_info` | Column names, row count and delimiter — no data. |
| `csv_read` | Chosen rows and columns (default rows 1–50). |
| `csv_query` | Rows where a column matches (`eq`, `neq`, `contains`, `gt`, `lt`, `gte`, `lte`, `regex`), only the columns you ask for. |
| `csv_write` ✎ | Create a CSV file or append rows. |

### document (6)

| Tool | What it returns |
|------|-----------------|
| `pdf_info` | Page count, file size, title, author — no text. |
| `pdf_extract` | Text of a page range, one entry per page. Only the requested pages are parsed; a page that cannot be read is reported on its own instead of failing the call. |
| `docx_extract` | Text of a Word document (`.docx`), paged with `offset` and `max_chars` (default 50,000, at most 1,000,000). |
| `pptx_info` | A PowerPoint overview: slide count and one compact row per slide — title, text length, notes length, number of pictures. Use it to pick slides. Pages with `start_slide` and `max_slides` (default 200, at most 500). |
| `pptx_extract` | Slide text. Ask for a range (`start_slide`, `end_slide`) and/or only slides that contain a phrase (`contains`, case-insensitive). Speaker notes only when `include_notes=true` (otherwise just their length). Returns as many slides as fit the response budget, plus `next_slide` to continue. |
| `pptx_image` | One picture from a slide deck (name from `pptx_extract`), with the same size and crop options as `read_media_file`. |

The PowerPoint tools read `.pptx`, `.pptm` and `.ppsx`. Old binary `.ppt` files get a
"convert to .pptx" error.

PDFs are read by a short-lived helper process (see [Security model](#security-model)),
which adds about 30–50 ms per PDF call; readable PDFs give the same replies as before.
A PDF that needs too much memory, takes longer than 30 seconds, or has more than 4 MiB
of text for one call (roughly 1,000 pages of dense text) is refused with
`RESOURCE_LIMIT` — the whole call fails, so ask for a smaller page range. The largest
PDF the tools can read is 64 MiB, whatever `max_pdf_file_size` allows. If the helper cannot be started, the call fails with
`INTERNAL_ERROR`.

### spreadsheet (3)

| Tool | What it returns |
|------|-----------------|
| `xlsx_info` | Sheet names and the size of each sheet's used range (`rows`, `columns`, plus `start` such as `"C5"` when it does not begin at A1) — no cell data. At most 500 sheets are listed (`sheets_total` gives the real count). |
| `xlsx_read` | The cells of one range in Excel notation — `B2:D10` means exactly those cells — cut to the used range. Without a range: the first 50 rows × 26 columns of the used range, first row as headers. At most 100,000 cells and 16 MiB of text per call. |
| `xlsx_query` | Non-empty cells matching a text or regex, with their absolute cell reference and row (`max_results` default 50, at most 1,000; `truncated: true` when it stops early). |

Reads modern workbooks (`.xlsx`, `.xlsm`, `.xlam`, `.xlsb`) in one streaming pass, so
memory grows with what you ask for, not with the size of the sheet. The format is
recognised from the file's content, not its name.

The old formats — Excel `.xls` (and any other file in the old Office container, which
includes password-protected workbooks) and OpenDocument `.ods` — are **off by default**,
because a damaged or hostile file of those types can crash the server. They are refused
with the error `FORMAT_DISABLED`; save the file as `.xlsx`, or set
`[security] allow_legacy_spreadsheets = true` if you trust the files. When switched on,
they are read whole, with no time or memory limit.

If a sheet cannot be scanned within 30 seconds — because it has many cells, or a few
cells with very long text — or a range is too large, the tool answers `RESOURCE_LIMIT`
and asks for a specific (smaller) range; for very large sheets, export them as CSV and
use the CSV tools. If time runs out in `xlsx_info`, the sheets it could not measure are
listed by name with `"incomplete": true`. On very wide sheets `xlsx_query` returns at
most 100,000 ÷ (sheet width) matching rows, with `truncated: true`.

A damaged workbook is refused with `XLSX_PARSE_ERROR` rather than read partly: a cell
outside the spreadsheet grid (beyond row 1,048,576 or column XFD) — `xlsx_info`
included — or a single value larger than 4 MiB (one cell value or inline string, a
comment, and similar) in the workbook (with its relationship file), the shared strings,
the styles, or any part inside the workbook's sheet folders (`xl/worksheets/`,
`xl/chartsheets/`, `xl/dialogsheets/`) — whether or not the workbook refers to it.
Other parts — macros, embedded objects, printer settings — are not limited this way,
so macro-enabled workbooks (`.xlsm`) open normally.

### manage (6) ✎

| Tool | What it returns |
|------|-----------------|
| `file_write` | Create or overwrite a file. Best for short files (under about 50 lines). |
| `file_write_chunked` | Write a long file in verified chunks (`start`, `append`, `finish`), so nothing is repeated. |
| `file_write_stream` | Copy or move a finished staging file into place, with optional SHA-256 check. |
| `file_copy` | Copy a file on disk — the content never enters the conversation. |
| `file_delete` | Delete a file. |
| `file_move` | Move or rename a file. |

### directory (2)

| Tool | What it returns |
|------|-----------------|
| `directory_list` | Folder contents with sizes and dates; depth, glob filters, sorting. Skips `.gitignore`d entries by default. |
| `directory_tree` | A compact text tree (default depth 3), optionally with sizes. |

### utility (1)

| Tool | What it returns |
|------|-----------------|
| `file_checksum` | SHA-256, MD5 or BLAKE3 of a file, without reading it into the conversation. |

### compat (14)

The same tool names as the reference MCP filesystem server, so existing prompts keep
working. Their descriptions point the model to the cheaper tools above.

`read_file`, `read_text_file`, `read_media_file`, `read_multiple_files`, `write_file` ✎,
`edit_file` ✎, `create_directory` ✎, `list_directory`, `list_directory_with_sizes`,
`directory_tree_compat`, `move_file` ✎, `search_files`, `get_file_info`,
`list_allowed_directories`

**`read_media_file` is the image viewer.** It returns a real image the model can see
(PNG, JPEG, GIF, WebP, BMP; SVG comes back as text). It lives in the `compat` category,
so switching `compat` off also removes it.

| Parameter | Effect |
|-----------|--------|
| `max_dimension` | Longest side in pixels (default 1024, allowed 64–4096). Never enlarges. |
| `info_only` | Format, width, height and file size only — no picture, almost no tokens. |
| `crop_x`, `crop_y`, `crop_width`, `crop_height` | Give all four to cut out a region (in the original image's pixels) before shrinking, so a small region comes back in full detail. |

The reply is one line of metadata plus the picture, shrunk and re-encoded to fit
`[defaults] image_max_output_bytes` (default 600,000 bytes). An image that is already
small enough is sent unchanged.

---

## Saving tokens: which tool to use

| You want to… | Use | Why |
|--------------|-----|-----|
| Know whether a file is large | `file_info` | No content at all |
| Find where something is in one file | `file_grep` | Line numbers only |
| Find which files mention something | `file_search` with `return_mode: "lines"` or `"count"` | 80–95% smaller than full matches |
| Read part of a file | `file_head`, `file_tail`, `file_read_lines` | Only those lines |
| Change one or two places | `file_replace`, `file_insert` | Returns a summary, not the file |
| Change three or more places | `file_batch_edit` | One call, one summary |
| Write a new short file | `file_write` | One call |
| Write a new long file | `file_write_chunked` | Each chunk is verified; nothing is repeated |
| Assemble a file from pieces | `file_append` → `file_write_stream` | Build a staging file, then move it into place |
| Duplicate a file | `file_copy` | Zero conversation cost |
| Look at an image | `read_media_file` with `info_only`, then the default size, then a crop | Pay for detail only where you need it |
| Read a slide deck | `pptx_info` → `pptx_extract` with a range or `contains` | Only the slides you need |
| See a picture in a deck | `pptx_image` | One picture, sized like `read_media_file` |
| Get a value from JSON | `json_query` | Only the matching nodes |

---

## Configuration

SurgicalFS reads a TOML file. It looks in this order:

1. the path given with `--config`;
2. folders given on the command line (no file, built-in defaults);
3. `surgicalfs.toml` next to the binary;
4. your user configuration folder: `%APPDATA%\surgicalfs-mcp\config.toml` (Windows),
   `~/Library/Application Support/surgicalfs-mcp/config.toml` (macOS),
   `~/.config/surgicalfs-mcp/config.toml` (Linux).

Only `[security] allowed_directories` is required. Unknown keys are ignored without a
warning. [`surgicalfs.toml.example`](surgicalfs.toml.example) explains every key.

| Section · key | Default | Meaning |
|---------------|---------|---------|
| `[security] allowed_directories` | — (required) | Folders the server may use. |
| `[security] follow_symlinks` | `false` | Follow symbolic links. Links that lead outside the allowed folders are refused either way. |
| `[security] read_only` | `false` | Switch off tools that change files (same as `--read-only`). |
| `[security] max_file_size` | `5242880` (5 MiB) | Largest file a tool opens. See [File size limits](#file-size-limits). |
| `[security] max_pdf_file_size` | follows `max_file_size` | Limit for the PDF tools. PDFs above 64 MiB are refused anyway (see [File size limits](#file-size-limits)). |
| `[security] max_image_file_size` | follows `max_file_size` | Limit for images (`read_media_file`, and each picture in `pptx_image`). 1 MiB–1 GiB. |
| `[security] max_pptx_file_size` | follows `max_file_size` | Limit for the PowerPoint tools. 1 MiB–1 GiB. |
| `[security] allow_legacy_spreadsheets` | `false` | Allow old Excel (`.xls`) and OpenDocument (`.ods`) files. Only for files you trust. |
| `[search] ripgrep_path` | `"auto"` | `auto` = `PATH`, then next to the binary, then built-in search; or a full path. |
| `[search] max_results` | `100` | Default number of search matches. A call can ask for up to 1,000. |
| `[search] default_context_lines` | `2` | Context lines around `file_search` matches (at most 20). |
| `[search] respect_gitignore` | `true` | Skip `.gitignore`d paths in searches and listings. Only `.gitignore` and `.ignore` files in the folders are read, not `.git/info/exclude` or your global ignore file. |
| `[defaults] head_lines`, `tail_lines` | `50` | Default lines for `file_head` / `file_tail`. |
| `[defaults] max_read_lines` | `500` | Largest `file_read_lines` range. |
| `[defaults] encoding` | `"auto"` | `auto` (UTF-8, falling back to Windows-1252), `utf-8`, `utf-8-bom`, `latin-1` / `windows-1252`. |
| `[defaults] image_max_dimension` | `1024` | Longest side of returned pictures, 64–4096. |
| `[defaults] image_max_output_bytes` | `600000` | Most bytes per returned picture, 16 KiB–16 MiB. |
| `[response_budget] max_response_lines` | `200` | Most lines per text reply (0 = no limit). |
| `[response_budget] max_response_bytes` | `32768` | Most bytes per text reply (0 = no limit). |
| `[response_budget] truncation_mode` | `"smart"` | `smart` cuts at a line break, `hard` at the byte limit. |
| `[tools] enable` | all categories | Categories to offer (see below). |
| `[runtime] idle_timeout_secs` | `0` | stdio only: exit when idle this long (0 = never). |
| `[server] transport` | `"stdio"` | `stdio` or `http`. |
| `[server] bind` | `"127.0.0.1:8787"` | HTTP address for `/mcp`. |
| `[server] control_bind` | `"127.0.0.1:9787"` | Dashboard address. Must be a loopback address with a port. |
| `[server] auth_token` | `""` | Bearer token for apps that can send a header. |
| `[server] oauth_mode` | `"off"` | `off`, `auto_approve` or `full`. See [Sign-in](#sign-in-modes). |
| `[server] max_concurrent_requests` | `10` | Tool calls that may run at once; more get an "at capacity" error. |
| `[server] request_timeout_secs` | `120` | Reserved; not used yet. |
| `[logging] log_dir` | `""` | Folder for daily JSON log files (empty = console only). |
| `[logging] retention_days` | `0` | Delete log files older than this (0 = keep). |
| `[analytics] log_dir` | `""` | Folder for daily usage history (empty = this run only, in memory). |
| `[analytics] retention_days` | `90` | Delete history files older than this (0 = keep). |
| `[analytics] chars_per_token` | `4.0` | Used to estimate tokens from bytes. |
| `[dashboard] tunnel_url` | `""` | Public address shown on the dashboard's connection path. Display only. |
| `[oauth] ...` | — | Sign-in settings: see [Sign-in providers](#sign-in-providers). |

### Tool categories

Every tool description is sent to the model in every conversation. Offer only the
categories you use:

```toml
[tools]
enable = ["inspect", "search", "mutate", "manage", "directory", "utility"]
```

| Profile | Categories | Tools | Tool descriptions (est.) |
|---------|------------|-------|--------------------------|
| Full (default) | all 11 | 50 | ~15,000 tokens |
| Core | inspect, search, mutate, manage, directory, utility | 21 | ~7,000 tokens |
| Core + formats | Core + json, csv, document, spreadsheet | 36 | ~11,000 tokens |
| Compat only | compat | 14 | ~4,000 tokens |

Estimates assume about 300 tokens per tool. Some apps limit how many tools they load;
a profile keeps you under such a limit. In HTTP mode you can also switch single tools
on and off from the dashboard's Tools tab without a restart.

---

## File size limits

Each kind of file has its own limit, so you can allow large PDFs or slide decks without
allowing every tool to open huge files:

| Key | Applies to | Default |
|-----|-----------|---------|
| `max_file_size` | every tool without its own limit (text, JSON, CSV, Word, spreadsheets, …) | 5 MiB |
| `max_pdf_file_size` | `pdf_info`, `pdf_extract` (effectively at most 64 MiB) | same as `max_file_size` |
| `max_image_file_size` | `read_media_file`, and each picture `pptx_image` reads from a deck | same as `max_file_size` |
| `max_pptx_file_size` | `pptx_info`, `pptx_extract`, `pptx_image` (the deck file) | same as `max_file_size` |

`max_image_file_size` and `max_pptx_file_size` must be between 1 MiB and 1 GiB; any
other value stops the server at startup with a message naming the key.

**Live limits panel.** In HTTP mode, the dashboard's Settings tab has a "File size
limits" table with the same four rows. Each special limit can follow the general one
("Same as all files"). Changes take effect on the next tool call, without a restart,
and are saved in `surgicalfs-limits.json` next to the configuration file, which takes
precedence over the TOML values. "Reset to config file" deletes it.

Besides file size, the parsers for untrusted file types have their own fixed bounds,
because a small file can still unpack into something enormous:

- Images: at most 50 megapixels and 20,000 pixels per side. A picture that does not
  fit the output budget is re-encoded at most three times, each attempt sized from the
  previous result.
- **Work memory.** The image tools, the spreadsheet tools, `docx_extract` and the PDF
  tools reserve the memory they will need before they start. Small jobs (up to 96 MiB) share 256 MiB;
  larger ones share 768 MiB, so small jobs never wait behind a huge one. At most 1 GiB
  is reserved in the whole server. A call that does not fit waits its turn for up to 10
  seconds, then gets a "busy, try again" error; at most two large calls may wait, a
  third is refused at once, and a single call needing more than 768 MiB is refused.
- **PDFs.** The PDF helper may use 8 × the file size + 128 MiB of memory, at least
  192 MiB and at most 768 MiB. Each PDF call reserves that, plus the file size, plus
  64 MiB for reading the reply (at most 4 MiB of text per call), so at most about three
  PDF calls run at once (others wait up to 10 seconds, then get "busy") and a PDF
  larger than 64 MiB is refused whatever `max_pdf_file_size` says.
- PowerPoint, Word and Excel files are zip archives: at most 10,000 entries and a fixed
  allowance of reading work per call. Workbook parts: at most 128 MiB each unpacked,
  256 MiB together, 48 MiB for the parts loaded when the workbook is opened, and 4 MiB
  for any single value. Word: `document.xml` at most 64 MiB unpacked, and never larger
  than the archive says it is.
- Image, PowerPoint and spreadsheet calls stop after 30 seconds of work with a
  `RESOURCE_LIMIT` error.

---

## Remote access

To use SurgicalFS from an app that cannot start a local program — a web-based AI app,
or an assistant on another device — run it as an HTTP server and make it reachable
through a tunnel or reverse proxy.

### Run over HTTP

```bash
surgicalfs-mcp --config /path/to/surgicalfs.toml --transport http --bind 127.0.0.1:8787
```

or in the configuration file:

```toml
[server]
transport = "http"
bind = "127.0.0.1:8787"
```

Then point a tunnel or reverse proxy (Cloudflare Tunnel, ngrok, Caddy, nginx, …) at
`127.0.0.1:8787` and give your AI app the public address with `/mcp` at the end, for
example `https://mcp.example.com/mcp`. Hosted AI apps connect from the internet, so a
`localhost` address does not work for them.

The HTTP endpoint is stateless: every request is a plain JSON-RPC POST with a JSON
reply — no streaming, no sessions — which survives tunnels that cut long-lived
connections. Request bodies are limited to 1 MiB.

**Public routes** (what the tunnel exposes):

| Route | Purpose |
|-------|---------|
| `POST /mcp` | The MCP endpoint. |
| `GET /health` | Liveness check, no authentication; reveals no paths or settings. |
| `GET /.well-known/oauth-protected-resource[/mcp]`, `GET /.well-known/oauth-authorization-server` | Sign-in discovery (only when sign-in is on). |
| `POST /register` | Apps register themselves (only when sign-in is on). |
| `GET`, `POST /authorize` | Sign-in start; in `full` mode also the invite pages. |
| `GET`, `POST /oauth/<provider id>/callback` | Where a sign-in provider sends the person back (`full` mode). |
| `POST /token` | Apps exchange a sign-in for tokens. |

Every request on these routes is written to the log (method, path, status, time, client
address, user agent) — never request bodies, query strings or token values.

> **Protect the endpoint.** Anyone who can reach `/mcp` without protection can read and
> change everything in your allowed folders. Use sign-in (`oauth_mode = "full"`) or a
> token, and consider `--read-only` for remote use.

### Ways to authenticate

| Option | Good for | How |
|--------|----------|-----|
| **Sign-in required** (`oauth_mode = "full"`) | Any app that supports MCP sign-in (OAuth), including web-based AI apps | People sign in with a provider you choose; you decide which apps and which people get in. |
| **Access token** (`auth_token`) | Apps that let you add an `Authorization` header | Every request must carry `Authorization: Bearer <token>`. |
| **Open, no sign-in** (`oauth_mode = "auto_approve"`) | Only behind a firewall that already decides who can connect | Satisfies apps that insist on a sign-in step, but approves everything. Not protection. |

In `full` mode a non-empty `auth_token` is accepted alongside sign-in, so header-based
apps keep working; an empty token never opens `/mcp`.

### Sign-in modes

`[server] oauth_mode`, also switchable on the dashboard's Access tab (applies after a
restart):

- **`off`** (default) — no sign-in pages. `/mcp` is protected only by `auth_token`
  (or open if it is empty).
- **`auto_approve`** ("Open, no sign-in") — serves the sign-in endpoints and approves
  every request without a login; `/mcp` does not check the tokens it hands out. Some
  apps refuse to connect to a server that offers no sign-in step at all; this mode
  exists for them, behind a firewall.
- **`full`** ("Sign-in required") — real authentication:
  1. The app registers and opens a sign-in page in your browser.
  2. You sign in at a provider you configured (Google, Microsoft, GitHub, or any other
     OpenID Connect service).
  3. If your account is allowed, a consent page names the app, where the result will be
     sent, and your account. You tick "I started this connection from my own AI app
     just now" and press Allow.
  4. The app receives a one-hour access token and a 30-day refresh token. `/mcp`
     refuses every request without a valid token.

  In `auto_approve` and `full`, an app can only connect when its **redirect address**
  (where the sign-in result is sent) is allowed. See [Approving AI apps](#approving-ai-apps).

### Sign-in providers

A provider is a service people sign in with. Two kinds:

- **`oidc`** — any OpenID Connect provider. You give its issuer URL; the server reads
  the provider's published configuration from it.
- **`github`** — GitHub (or GitHub Enterprise Server), which does not use OpenID
  Connect. The server reads the account and its primary verified email from the GitHub
  API.

The dashboard (Access tab → Sign-in providers → Add provider) has presets:

| Preset | Kind | Issuer / addresses |
|--------|------|--------------------|
| Google | `oidc` | `https://accounts.google.com` |
| Microsoft | `oidc` | `https://login.microsoftonline.com/common/v2.0` (any organisation or personal account) |
| GitHub | `github` | `https://github.com`, API `https://api.github.com` |
| Other (OpenID Connect) | `oidc` | you enter the issuer |

To set one up:

1. Set the **public address** (the `issuer`): the https origin your AI app uses, without
   `/mcp`, for example `https://mcp.example.com`.
2. Add the provider in the dashboard and pick a short name (`id`, for example
   `google`). The dashboard shows the **address to register at the provider**:
   `<issuer>/oauth/<id>/callback`.
3. At the provider, create an OAuth app (a "web application" client) and paste that
   address as its redirect or callback URL. The provider gives you a client ID and a
   client secret.
4. Enter the client ID and secret in the dashboard, save, press **Test** to check the
   provider can be reached, and restart the server.

With more than one provider enabled, people choose one on a sign-in page. In TOML, a
provider is an `[[oauth.providers]]` block — see `surgicalfs.toml.example`.

> The OpenID Connect and GitHub sign-in code is tested against simulated providers in
> the test suite. Microsoft and GitHub sign-in have not yet been tried against the real
> services; please report problems.

### Approving AI apps

An app is identified by its redirect address. Apps that finish sign-in on your own
computer (`http://127.0.0.1:…`, `http://localhost:…`) are allowed by default ("Allow
apps that run on this computer" on the Access tab). Every other app must be approved
once:

1. Connect from the app. The first attempt is refused.
2. On the dashboard, the Access tab shows the app under **Requests**, with the name it
   gives itself and its redirect address.
3. Press **Allow**. An "Allow this app?" dialog shows the complete host and the full
   address. Check it — the name an app gives itself proves nothing; the end of the host
   name shows who owns it — and confirm.
4. Connect from the app again.

The Requests list holds up to 20 apps. A new request never pushes an older one out:
when the list is full, further requests are counted ("N more requests are not shown…")
instead, and **Clear list** empties it so you can connect again. A request disappears
60 minutes after it was last seen. If the list keeps filling with requests you do not
recognise, add your app's address by hand instead (below).

You can also add an address by hand (AI apps → Add manually, with the same
confirmation) or in TOML
(`[oauth] allowed_redirect_uris`). Allowed addresses are `https://…` or an app scheme
such as `com.example.app:/callback`; browser and system schemes are always refused.
Removing an app cuts off its sessions at once. Approvals apply immediately, without a
restart.

### Allowing people

Nobody can sign in until you allow them. Two ways:

- **Invite link** (recommended). Access tab → People → **Invite** creates a one-time
  link, valid for 10 minutes (at most 5 at a time; a restart clears them). It adds
  exactly the account that signs in with it, pinned to that provider account:
  1. Open the link in the browser that should be let in and press **Use this invite in
     this browser**. (Opening the link alone changes nothing, so a chat or email link
     preview cannot use it up.)
  2. Connect from your AI app and sign in. The page shows the account and asks
     **Add this account and continue**. Press it only if it is the right account.
  3. The consent page follows as usual.

  If the person signs in first and sees "not on the allowed list", they open the invite
  link in the same browser, press the button, go back and press **Continue**. On
  another device, `https://<your address>/authorize?invite` has a field for typing the
  code shown next to the link.
- **Add by email.** Access tab → People → Add by email, or `[[oauth.identities]]` in
  TOML. This matches any account at that provider whose address the provider reports
  as verified. It works only for providers with one fixed issuer — not for multi-tenant
  ones such as the Microsoft preset; use an invite there.

The Access tab also lists recent sign-in attempts that were turned away. That list is
information only; nothing in it can let anyone in.

### Firewalls

If you put an IP allowlist in front of the server (for example, only your AI provider's
outgoing addresses may reach `/mcp`), people's **browsers** must still reach the sign-in
pages. Allow every address on exactly these paths:

- `/authorize` (sign-in start and invite links), and
- `/oauth/<id>/callback` for each enabled provider (in `full` mode).

The Access tab's "Firewall help" lists the exact paths for your current settings, with
an example rule. `/mcp`, `/token` and `/register` are called by the app's servers, not
by browsers, and can stay behind the allowlist.

### Running as a Windows service

[Shawl](https://github.com/mtkennerly/shawl) runs SurgicalFS as a service that starts
with Windows and restarts after a failure:

```powershell
shawl add --name SurgicalFS-MCP --restart-if-not 0 --stop-timeout 10000 -- `
    "C:\path\to\surgicalfs-mcp.exe" --config "C:\path\to\surgicalfs.toml" --transport http --bind 127.0.0.1:8787
Set-Service -Name SurgicalFS-MCP -StartupType Automatic
Start-Service SurgicalFS-MCP
```

The dashboard's **Restart** button exits with code 1, so the service manager starts the
server again; **Stop** exits with code 0 and it stays stopped. Ctrl+C or a service stop
shuts down gracefully: open requests finish, then the process exits.

---

## The dashboard

In HTTP mode a second listener serves a dashboard at `http://127.0.0.1:9787/dashboard`
(`[server] control_bind`). It is only reachable from your own computer and is never
meant to go through a tunnel. **Type or paste that address into your browser's address
bar** (or use a bookmark). A link on a web page — including this README viewed on a
website — is refused on purpose. Six tabs:

| Tab | What it is for |
|-----|----------------|
| **Overview** | Is the server healthy? Requests, errors, average response time, calls in progress and memory, with small trend lines; a response-time chart you can compare with today and the last 7 days; a live feed of tool calls (file names only, never contents); the connection path. |
| **Access** | Who and what may connect: sign-in mode and public address, sign-in providers, **Requests** from AI apps waiting for approval, allowed AI apps and connected apps, people and invite links, the access token for header-based apps, firewall help, "Sign out everyone", and reset to the configuration file. A first-run guide walks through setting up sign-in. |
| **Tools** | Switch tools and categories on or off while the server runs (saved in `surgicalfs-state.json`). Read-only mode cannot be overridden here. |
| **Usage** | Where the tokens go: the tool list versus tool results, and bytes and estimated tokens per tool and per folder. Today / 7 / 30-day history and downloads need file logging. |
| **Logs** | Turn file logging (logs plus usage history) on or off — applies after a restart — and read or download log files. |
| **Settings** | File size limits (live), dashboard refresh rate and feed length (saved in the browser), and server facts. |

Restart and Stop sit in the header. When a change needs a restart, a bar lists what is
waiting and offers **Restart now**.

### How the dashboard is protected

- It listens on a loopback address only. `control_bind` must be `127.x.x.x:<port>`,
  `[::1]:<port>` or `localhost:<port>` with a port from 1 to 65535; anything else stops the
  server at startup with a message naming the key. After binding, the server checks
  again that the address it actually got is a loopback address.
- The page that carries the token is only served when you opened it yourself: a typed
  or pasted address, a bookmark, a link opened by another program, or the dashboard
  reloading itself. A link or script on another web page gets a short refusal page
  without the token ("The dashboard does not open from links on other pages…").
- It answers only requests addressed to its own name — `127.0.0.1`, `localhost`,
  `[::1]` or the configured address, on its own port — and refuses changes sent from
  other websites. This stops a web page from reaching it by pointing its own domain at
  your computer (DNS rebinding).
- It cannot be shown inside another page: every reply carries `X-Frame-Options: DENY`
  and a strict `Content-Security-Policy` (no inline scripts, `frame-ancestors 'none'`),
  plus `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`, and
  `Cache-Control: no-store`. The page's script also refuses to run inside a frame.
- Every API call needs a per-start random token plus the header `X-SurgicalFS-Ctl: 1`.
  The token changes at each start. It is written to `surgicalfs-ctl.token` next to the
  configuration file, and the dashboard page carries it in
  `<meta name="sfs-ctl-token">`, which is how your browser gets it. The page never
  stores it in the browser.
- Approving an app always goes through a confirmation that shows where sign-in results
  will be sent.
- For the first second after the dashboard appears — opened, reloaded, or brought
  back with the Back button — a mouse button, finger or key pressed then does nothing,
  however long it is held and whatever happens before it is released. Pressing again
  afterwards works normally. Another page therefore cannot time a double-click so that
  the second click lands on a dashboard control.

The page itself needs no login. **Any program or user account on the same computer
that can open a connection to 127.0.0.1 can therefore use the dashboard** — see
[Known limitations](#known-limitations).

### Control API

Scripts can use the same API as the dashboard. Every route except the three dashboard
files — the live feed `/events` included — needs `Authorization: Bearer <token>` and
`X-SurgicalFS-Ctl: 1`. Read the token from `surgicalfs-ctl.token`, or, if your script
runs under a different account from the server (for example, the server runs as a
Windows service), from the `content` of `<meta name="sfs-ctl-token">` in
`GET /dashboard`.

| Route | Method | Purpose |
|-------|--------|---------|
| `/dashboard`, `/dashboard.css`, `/dashboard.js` | GET | The dashboard (no authentication; `/dashboard` itself is refused when another web page opened it). |
| `/health` | GET | Status, version, uptime, memory, handles. |
| `/ready` | GET | Configuration summary, folder reachability, log and analytics folders. |
| `/metrics` | GET | Request counters, response-time buckets, process figures. |
| `/events` | GET | Live feed of tool calls and health samples (server-sent events; file names only; file names and other text fields cleaned — direction-override and zero-width characters removed, control characters and line separators shown as `?` — and cut to 200 characters). |
| `/admin/tools` | GET, POST | Tool list with descriptions; `{"action": "enable"\|"disable"\|"set", "targets": [...]}` with tool or category names. |
| `/admin/server` | POST | `{"action": "restart"\|"stop"}`. |
| `/admin/auth` | GET, POST | Access-token status, including `restart_required`; `generate` (returns the new token once), `set` (does not echo it), `clear`. Changes apply after a restart. |
| `/admin/logging` | GET, POST | File logging status; `enable`, `disable` (apply after a restart). |
| `/admin/limits` | GET, POST | File size limits; `set`, `reset` (live). |
| `/admin/oauth` | GET, POST | Sign-in settings, apps, people, invites and connected apps; actions such as `set_mode`, `put_provider`, `allow_app`, `clear_app_requests`, `create_invite`, `add_person`, `revoke_all`, `reset`. The app request list reports `apps_hidden`. Secrets are never returned. |
| `/analytics` | GET | Usage totals for this run, today, 7 and 30 days. |
| `/analytics/export?range=today\|week\|month\|all` | GET | Raw usage history (JSON lines). |
| `/logs` | GET | Log file list and the end of the newest file. |
| `/logs/download?file=surgicalfs.log.YYYY-MM-DD` | GET | One log file (the date must be plain digits). |

Example — switch off the editing tools:

```bash
curl -X POST http://127.0.0.1:9787/admin/tools \
  -H "Authorization: Bearer $(cat surgicalfs-ctl.token)" \
  -H "X-SurgicalFS-Ctl: 1" -H "Content-Type: application/json" \
  -d '{"action":"disable","targets":["mutate"]}'
```

### Files the server keeps next to the configuration

| File | Holds | Secret? |
|------|-------|---------|
| `surgicalfs-ctl.token` | The dashboard token for this run | Yes |
| `surgicalfs-auth.token` | The access token set from the dashboard (overrides `auth_token`) | Yes |
| `surgicalfs-oauth.json` | Sign-in settings from the dashboard, including provider client secrets (overrides `oauth_mode` and `[oauth]`) | Yes |
| `surgicalfs-oauth-store.json` | Token signing key, connected apps, refresh tokens (stored only as hashes) | Yes |
| `surgicalfs-state.json` | Which tools are switched on | No |
| `surgicalfs-limits.json` | File size limits from the dashboard | No |
| `surgicalfs-logging.json` | File logging on/off from the dashboard | No |

Files that hold secrets are private from the first byte: on Windows only the account
the server runs as (Modify), SYSTEM and Administrators (Full) can open them, with no
inherited permissions; elsewhere they have mode `0600`. If the permissions cannot be
set, nothing is written. (A failure to write `surgicalfs-ctl.token` at startup is
logged and the server keeps running; the dashboard still works.) A secret file written
by an older version keeps its old permissions until it is next rewritten. Keep all of
these files out of version control.

Without a configuration file they go to a private per-user folder:
`%LOCALAPPDATA%\surgicalfs` on Windows, `$XDG_STATE_HOME/surgicalfs` or
`$HOME/.local/state/surgicalfs` elsewhere (mode `0700`). The sign-in token store is then
kept in memory only, so a restart signs apps out. If no folder can be determined, no
secret is written at all and the dashboard actions that need saving say so.

---

## Security model

SurgicalFS gives an AI model access to your files, and in HTTP mode it can be reachable
from the internet. This is what it defends against and what it assumes.

**Files**

- Every path is checked against `allowed_directories` before any disk access, after
  resolving `..` and links; links leading outside are refused. A file or folder that
  does not exist yet must be one plain name inside a folder that passed the check.
- A path that names another computer, a pipe or a device is refused before anything
  is opened, unless one of your allowed folders is on that same network share.
- Search text, file filters and paths are passed to ripgrep as values only. Nothing a
  caller sends can switch on a ripgrep option.
- Searches and listings read ignore rules only from `.gitignore` and `.ignore` files.
  They do not follow a `.git` pointer file or git's global settings, which could name
  a path anywhere. A listing never walks through a link.
- `--read-only` removes every tool that changes files; nothing can switch them back on.
- Every change is written to a temporary file and then renamed into place, so a crash
  never leaves a half-written file. The temporary file gets a random name and is
  always a new file, so a link left in the folder cannot redirect the write. Copy and
  move refuse a link as their destination.
- Text tools leave binary files alone. A deck, PDF, picture or archive is never
  returned as text: the reply is a `BINARY_FILE` error that names the tool to use
  instead. A tool that writes text will not replace or add to a binary file; write to
  a new path, or delete the file first.
- The spreadsheet, PowerPoint, Word and PDF tools open a file once: the size limit is
  checked on the open file and everything is read from that same handle, so a file
  swapped or grown in the middle of a call cannot get past its limit.
- **PDFs are never parsed inside the server.** A small PDF can be built to unpack into
  gigabytes, and the PDF library gives no way to check first. So the server reads the
  file once, hands the bytes to a short-lived second copy of its own program, and
  takes back the result; if a file blows up, only the helper dies and the tool returns
  an error. On Windows the helper runs inside a job object — a hard memory cap, no
  starting other programs, killed if the server exits — and gets the file's bytes (not
  its path), an empty environment and no window. On Linux and macOS this release
  applies only the 30-second limit and the reply cap (see known limitations).
- Per-type size limits, the response budget, and fixed bounds on time and memory for the
  image, PowerPoint, Word and Excel parsers (see [File size limits](#file-size-limits)).
  A file's type is taken from its content, not its name. The old `.xls` and `.ods`
  readers cannot be bounded and are off by default.
- `unsafe` code is limited to Windows system calls (the process handle count, the
  stdin-pipe check, and the PDF helper's job object and handles) and the small memory
  allocator wrapper that ends the PDF helper cleanly when its memory cap is reached.

**Remote access** (`full` mode)

- Only apps whose redirect address you approved, and only people you allowed, get
  tokens. Each use of a token re-checks that the provider, the app and the person are
  still allowed, so removing any of them takes effect immediately.
- Sign-in uses PKCE on both legs, a browser-bound cookie, and single-use codes. The
  consent page needs a deliberate tick and click, cannot be framed, and names the app
  and the account.
- Access tokens are signed and last one hour. Refresh tokens last 30 days, are stored
  only as hashes, change on every use, and a reused old one revokes the whole chain.
  "Sign out everyone" ends every session at once.
- An invite pins one exact account (provider, issuer and the account's permanent id).
  An email entry needs a provider-verified address from a provider with a fixed issuer.
- If the sign-in settings are broken or unreadable, the server refuses all sign-ins and
  tokens rather than falling back to something weaker.
- The provider's identity token is accepted because it comes straight from the
  provider's token endpoint over TLS (as OpenID Connect allows); its signature is not
  checked separately.

**The dashboard**: loopback only, own-address and origin checks, no framing, only
served to a navigation you made yourself, per-start token plus a custom header; see [How the dashboard is protected](#how-the-dashboard-is-protected).
The live feed never shows file contents, search patterns or replacement text.

### Known limitations

- **The dashboard trusts everything on its own computer.** Any program or user account
  that can connect to 127.0.0.1 can open it and change sign-in settings. Do not run the
  server on a shared computer, or next to containers or sandboxes you do not trust.
- **No rate limiting.** Floods of requests are not throttled; use your tunnel's or
  proxy's rate limits.
- **The Requests list can be kept full by strangers.** A flood of fake connection
  attempts can fill it, so a real app's request is only counted as hidden. Add the
  app's address by hand (Access → AI apps → Add manually), or put rate limiting in
  front of the server.
- **Email entries are not tied to one account.** If the provider later gives that
  address to another account, that account gets in. Invites pin the exact account.
- **Microsoft and GitHub sign-in** have only been tested against simulated providers.
- **Linux: tested, but not yet run as a service.** On Linux (x86-64) 0.7.1 builds
  without warnings and its test suite passes. It has not yet been run as a
  long-running server there. **macOS** has not been built or tested at all.
- **No hard memory cap for the PDF helper on Linux and macOS** yet — only the
  30-second limit and the reply cap.
- **Large or slow PDFs.** PDFs above 64 MiB are refused, a call returns at most 4 MiB
  of text, and when a long extraction hits the 30-second limit the whole call fails
  (no partial result) — ask for a smaller page range.
- **Old spreadsheet formats**, once enabled, have no memory or time limits: a hostile
  `.xls` or `.ods` file can crash the server.
- **A running tool call cannot be cancelled.** Calls with a work deadline stop after 30
  seconds; others run to completion and hold one of the `max_concurrent_requests`
  slots meanwhile.
- **Restarts forget in-progress sign-ins:** unused invites, and apps that registered
  but never finished connecting (they register again).
- **`auto_approve` is not authentication**, and a server with `oauth_mode = "off"` and
  no `auth_token` is open to anyone who can reach it.

---

## Upgrading from 0.7.0

**0.7.1 is a security release. Please upgrade.** Replace the program and restart it;
no setting or saved file changes.

What 0.7.0 allowed, and 0.7.1 stops:

- **Windows: a file or folder created outside your allowed folders.** A path written
  in a particular way got past the check for new files, and past `create_directory`
  (the second also on Linux and macOS). Any tool that creates a file could be used.
- **A link redirecting a write.** A link left in a folder under the name of a
  temporary file sent the new content to wherever the link pointed. Copying onto a
  link that pointed nowhere created its target.
- **Search text read as a ripgrep option.** With ripgrep installed, search text that
  looked like an option could make ripgrep run a program.
- **Other computers contacted before the answer was "no".** A network path was opened,
  under the server's own account, before it was refused. A `.git` file written into a
  folder could make a search or a listing open any path it named.
- **Binary files treated as text.** A PDF made of plain text could be read and edited
  as text, and text tools could overwrite a deck or a document with text.

Each of these needs someone who can already call the tools: for example an AI app
that follows instructions hidden in a file it was asked to read.

What you may notice after upgrading:

1. **Binary files.** Text tools refuse them with a `BINARY_FILE` error that names the
   tool to use. A text tool will not replace or add to a binary file: write to a new
   path, or delete the file first.
2. **Names of new files and folders (Windows).** A new name cannot contain `:`, end in
   a dot or a space, or be a device name such as `NUL` or `COM1`.
3. **Network paths.** A path on another computer is refused unless one of your allowed
   folders is on that same share, written with the same server name.
4. **Ignore files.** Searches and listings follow `.gitignore` and `.ignore` files
   only. They no longer follow `.git/info/exclude` or your global git ignore file.
5. **Search limits.** One call returns at most 1,000 matches with at most 20 lines of
   context each, and paging reaches the first 5,000 matches.
6. **Copy and move.** `file_copy`, `file_move` and `file_write_stream` refuse a link as
   the destination and refuse to copy a file onto itself.
7. **Large files.** `file_append` and `csv_write` report the line or row count as
   `null` for a file larger than `max_file_size` (the text is still written).
8. **Linux and macOS.** A file rewritten by a tool keeps its permissions.

## Upgrading from 0.6

Most changes take effect on their own. Check these:

1. **Sign-in settings are migrated automatically.** Google sign-in settings from 0.6 —
   in the dashboard's settings file or the old TOML keys `google_client_id`,
   `google_client_secret`, `allowed_emails` — become a provider named `google`. Its
   callback address stays `<issuer>/oauth/google/callback`, so the registration at
   Google keeps working. Each allowed email becomes an email entry under People. The
   dashboard saves the new format the next time you change something.
2. **Approve your AI apps again.** 0.6 had a built-in list of trusted redirect addresses;
   0.7 trusts only the apps you approve (plus apps on your own computer). After the
   upgrade, connect from each app, allow it under **Access → Requests**, then connect
   again. This applies to `auto_approve` as well as `full`.
3. **Everyone signs in again once.** Old access and refresh tokens are no longer
   accepted. Registered apps are kept.
4. **People are added by email or by invite link.** Your migrated email entries keep
   working. Invites are the way to add accounts on multi-tenant providers or accounts
   without a verified email.
5. **`.xls` and `.ods` are off by default.** Old Excel files (including
   password-protected workbooks) and OpenDocument files are refused with
   `FORMAT_DISABLED`. Save them as `.xlsx`, or set
   `[security] allow_legacy_spreadsheets = true` if you need them and trust the files.
6. **Spreadsheet ranges use real Excel coordinates.** `B2:D10` now means those cells
   even when a sheet's data does not start at A1 (before, ranges counted from the first
   used cell). Sheets that start at A1 are unaffected.
7. **`read_media_file` returns a real image** instead of base64 text, shrunk to 1024
   pixels by default. Scripts that parsed the old `data_base64` field must change.
8. **Three new PowerPoint tools** in the `document` category. If you had switched tools
   on and off from the dashboard, they are switched on when at least one other
   `document` tool is.
9. **New size-limit keys** (`max_image_file_size`, `max_pptx_file_size`) are checked at
   startup: an out-of-range value stops the server with a message naming the key.
10. **The dashboard address must be loopback.** A non-loopback `control_bind` now stops
    the server at startup. The dashboard also answers only requests addressed to
    `127.0.0.1`, `localhost` or `[::1]` on its own port: an SSH tunnel must forward the
    same port number (`ssh -L 9787:127.0.0.1:9787 …`), and hosts-file aliases are
    refused.
11. **Scripts that read the live feed** with `/events?token=…` must send the token as
    `Authorization: Bearer …` plus `X-SurgicalFS-Ctl: 1`, like every other route.
12. **Scripts that call `/admin/oauth`**: the actions `set` and `clear` are gone (use
    `set_mode`, `set_issuer`, `put_provider`, `reset`, …), and the response no longer
    has `google_callback_url` or `waf_expression_hint` (see `browser_paths`).
    `POST /admin/auth {"action":"set"}` no longer echoes the token; `GET /admin/auth`
    has a new `restart_required` field.
13. **The dashboard has six tabs.** The old OAuth panel is now the Access tab. Open
    the dashboard by typing or pasting its address into the address bar, or from a
    bookmark: a link on another web page is refused.
14. **Firewall rules:** the sign-in paths are now `/authorize` plus
    `/oauth/<id>/callback` for each enabled provider. With only the migrated `google`
    provider they are the same as in 0.6. Invite links use `/authorize`.
15. **Without a configuration file**, state files now go to a private per-user folder
    instead of the shared temporary folder.
16. **Secret files are private to the account the server runs as.** If the server runs
    as a Windows service (for example as LocalSystem), only SYSTEM and Administrators
    can read `surgicalfs-ctl.token` once 0.7 rewrites it — a script running under your
    own account must take the token from the dashboard page
    (`<meta name="sfs-ctl-token">`) instead. Files written by 0.6 keep their old
    permissions until they are next rewritten.
17. **PDFs are read by a helper process.** Replies are unchanged, each PDF call takes
    about 30–50 ms longer, one call returns at most 4 MiB of text, and PDFs larger than
    64 MiB are now refused even if `max_pdf_file_size` allows more.

---

## Development

```bash
cargo build              # debug build
cargo build --release    # optimised, stripped release build
cargo test               # the test suite (1013 tests on Windows, 989 on Linux)
cargo clippy --all-targets   # lint; zero warnings expected
cargo fmt                # format
```

On Linux add `--target x86_64-unknown-linux-gnu` to the build, test and clippy
commands. Linux runs fewer tests because some cover Windows-only code, such as the
PDF helper's memory cap.

Source layout:

```
src/
├── main.rs              CLI, configuration loading, stdio and HTTP startup
├── config.rs            configuration types, defaults, tool categories
├── server.rs            MCP tool definitions and dispatch
├── handler.rs           stateless JSON-RPC-over-HTTP handler and access log
├── pathguard.rs         allowed folders, links, per-type size limits
├── control.rs           dashboard and control API
├── shared.rs            state shared by the MCP server and the dashboard
├── state.rs             state files next to the configuration
├── analytics.rs         usage counting and history
├── metrics.rs           counters, response-time buckets, process sampler
├── redact.rs            what the live feed may show
├── lifecycle.rs         shutdown, idle exit, cleanup of temporary files
├── search_backend.rs    ripgrep or built-in search
├── response_budget.rs   the text reply ceiling
├── encoding.rs          text encoding detection
├── errors.rs            structured errors
├── oauth/               sign-in: modes, providers, access lists, pages, token store
└── tools/               one module per tool family, plus media.rs (images),
                         pptx.rs, zipguard.rs (safe zip opening) and
                         workguard.rs (time and memory bounds)
```

Main dependencies: `rmcp` (MCP SDK), `tokio`, `axum`, `calamine` (spreadsheets),
`pdf-extract` (PDF), `zip` + `quick-xml` (Word and PowerPoint), `image` + `png`
(pictures), `serde_json_path` (JSONPath), `csv`, `regex`, `ignore` and `walkdir`,
`reqwest` with rustls (sign-in providers), `hmac` + `sha2` (tokens), `sysinfo`.

---

## Version history

| Version | Changes |
|---------|---------|
| **0.7.1** | **Security release: please upgrade from 0.7.0.** Closes ways to create files or folders outside the allowed folders (a path spelling on Windows, `create_directory`, a link at a temporary file's name), search text reaching ripgrep as an option, and network paths or `.git` pointers being opened before they were refused. Text tools no longer read or overwrite binary files and name the right tool instead. Search limits. A rewritten file keeps its permissions on Linux and macOS. See [Upgrading from 0.7.0](#upgrading-from-070). |
| 0.7.0 | **Images, slide decks, any sign-in provider, any AI app.** `read_media_file` returns real images with size and crop control (1024 px default). New `pptx_info`, `pptx_extract`, `pptx_image` with ranges, phrase filter and self-paging output. Per-type size limits for images and decks (live on the dashboard). Bounded time and memory for every file parser; PDFs parsed only in a contained helper process; a zip guard for Office files; a shared work-memory budget in two lanes; `.xls`/`.ods` off by default; spreadsheets read in one streaming pass with real Excel coordinates; the spreadsheet, PowerPoint, Word and PDF tools open each file once. Sign-in rebuilt: generic OpenID Connect and GitHub providers (presets for Google, Microsoft, GitHub), no built-in list of AI apps — apps are approved on the dashboard, people are added by invite link or email, live access lists, stateless app registration, tokens bound to the approved app. Dashboard rebuilt with six tabs and an Access area; own-address and origin checks, no framing, strict response headers, only opens from a navigation you made, ignores presses made in the first second after it appears; `control_bind` must be loopback; secret files private to the server's account. Also ships the work done after 0.6.0: a separate PDF size limit, live size limits, more robust PDF extraction, the data-plane access log and the first sign-in modes. Several rounds of independent security review. 50 tools. |
| 0.6.0 | Dashboard and usage analytics: per-tool and per-folder token tracking, usage history, response-time chart, trend lines, log viewer, access-token management, logging toggle, restart and stop. 47 tools. |
| 0.5.0 | Native HTTP transport (one process, no bridge), dashboard with live metrics and tool switching, structured logs, atomic writes, Windows service support. |
| 0.4.2 | Idle self-exit for stdio processes behind gateways that never stop them. |
| 0.4.1 | Security fixes: overflow in `file_grep` paging, validation of category names. |
| 0.4.0 | Tool categories, `.gitignore` support, `--read-only`, search paging, `expected_content` checks. |
| 0.3.x | `file_copy`; `file_grep`; search return modes; fixes to multi-line replace, PDF pages, chunked-write sessions. |
| 0.2.0 | Fixed empty tool list; built-in search fallback; UTF-8-safe truncation. |
| 0.1.0 | First release. |

---

## Roadmap

- **Dashboard: link each browser once** — so the dashboard no longer trusts every
  program on the computer.
- **Rate limiting** for the public endpoints.
- **Client ID metadata documents** — the newer MCP way for apps to identify themselves
  without registering.
- **MCP Roots** — let apps change the allowed folders without a restart.
- **File diff tool** — a unified diff between two files.
- **Archives** — list and extract zip files.

---

## Licence

MIT. See [LICENSE](LICENSE).

## Acknowledgements

Built with the [Rust MCP SDK (rmcp)](https://github.com/modelcontextprotocol/rust-sdk).
SurgicalFS implements the [Model Context Protocol](https://modelcontextprotocol.io), an
open standard for connecting AI assistants to tools and data.

The content check on edits (`expected_content` on `file_patch_lines` and `file_insert`)
is inspired by [safurrier/mcp-filesystem](https://github.com/safurrier/mcp-filesystem) by
Alex Furrier (MIT licensed).
