# SurgicalFS MCP Server

A filesystem server for AI assistants that puts only what is needed into the
conversation. SurgicalFS speaks the [Model Context Protocol](https://modelcontextprotocol.io)
(MCP), so any MCP app — desktop assistants, code editors, command-line agents, web-based
AI apps — can use it to read, search, edit and inspect files on your computer.

**Version 0.7.6** · **50 tools** · single Rust binary · developed and tested on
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
- [Connecting AI services](#connecting-ai-services)
- [Connecting Claude and Gemini](#connecting-claude-and-gemini)
- [The dashboard](#the-dashboard)
- [Security model](#security-model)
- [Upgrading from 0.7.5](#upgrading-from-075)
- [Upgrading from 0.7.4](#upgrading-from-074)
- [Upgrading from 0.7.3](#upgrading-from-073)
- [Upgrading from 0.7.1](#upgrading-from-071) (this also covers 0.7.2 and 0.7.3)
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
and connect over the internet — see [Remote access](#remote-access). The steps for
Claude and for Gemini are in [Connecting Claude and Gemini](#connecting-claude-and-gemini).

### Command-line flags

| Flag | Meaning |
|------|---------|
| `--config <path>` | Configuration file. Without it, the server uses folders given as arguments, then looks for `surgicalfs.toml` next to the binary, then in your user configuration folder. |
| `--read-only` | Switch off every tool that changes files. Wins over every other setting. |
| `--transport stdio\|http` | How apps connect (default `stdio`). Overrides `[server] transport`. |
| `--bind <address:port>` | HTTP address for `/mcp` (default `127.0.0.1:8787`). Overrides `[server] bind`. |
| `--idle-timeout-secs <n>` | stdio only: exit after *n* idle seconds (default 0 = never). For old gateway setups. |
| `--log-level <level>` | `error`, `warn`, `info` (default), `debug`, `trace`. `RUST_LOG` overrides it. |
| `--dashboard-link` | Print the dashboard's address and the key that links a browser to it, each on a line of its own, then end. Starts no server. Use it with the same `--config` (or folders) as the server. See [Linking a browser](#linking-a-browser). |
| `<folder> ...` | Allowed folders, when there is no configuration file. |

---

## Tools

50 tools in 11 categories. Every tool checks the path against your allowed folders
before it touches the disk. Tools marked ✎ change files and are switched off by
`--read-only`.

Every tool says whether it only reads. Clients that ask you to confirm a call before a
tool changes something use this, and skip the confirmation for tools that only read.
`create_directory` and `file_append` also say that they only add, and never replace or
remove anything.

The server takes a number, a yes/no value or a list also when a client sends it in
another form: `3.0` or `"3"` for 3, `"true"` for true, a list written as JSON text. A
text parameter is never changed: a file whose content is `123` is written as `123`.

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
| `json_mutate` ✎ | Set, delete, insert or append at JSONPath locations. Every operation needs a `query`, a path such as `$.items[0].name` (`$` alone is the whole document; `..` is not read outside brackets, while `$['a..b']` names the key `a..b`). `set`, `insert` and `append` need a `value` (send `null` to write null). Returns the results, not the document. |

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
| `[security] allowed_directories` | — (required) | Folders the server may use. The dashboard can change this list. A list saved there takes the place of this one until you go back to it (see [Choosing the folders in the dashboard](#choosing-the-folders-in-the-dashboard)). |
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
| `[server] control_bind` | `"127.0.0.1:9787"` | Dashboard address. Must be a loopback address with a port. A name (`localhost:9787`) is bound at the first address it gives, and at no other: if that address is taken the server stops and says which. Write the address as numbers if you need a particular one. |
| `[server] auth_token` | `""` | Bearer token for apps that can send a header. |
| `[server] oauth_mode` | `"off"` | `off`, `auto_approve` or `full`. See [Sign-in](#sign-in-modes). |
| `[server] allowed_origins` | none | Websites that may send requests to `/mcp` from a web browser, for a server with no access token and no sign-in. One exact origin per entry, such as `"https://app.example.com"`. See [Security model](#security-model). |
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

An AI service that asks for a client ID and a client secret in its own settings does not
register itself. See [Connecting AI services](#connecting-ai-services).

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

## Connecting AI services

A web-based AI service connects over the internet. It needs two things from your server:

- An HTTPS address that ends in `/mcp`, for example `https://mcp.example.com/mcp` (see
  [Run over HTTP](#run-over-http)).
- Sign-in. Choose "Sign-in required" and allow the people who may use it (see
  [Sign-in modes](#sign-in-modes) and [Allowing people](#allowing-people)). Sign-in is
  what protects the server.

How you connect depends on how the service identifies itself.

For Claude and for Gemini, the steps are written out in
[Connecting Claude and Gemini](#connecting-claude-and-gemini).

### A service that connects by itself

Most services register themselves when you give them the server's address. Connect from
the service. The first attempt is refused, and the service shows up on the dashboard's
Access tab under **Requests**. Allow it and connect again, as described in
[Approving AI apps](#approving-ai-apps). Nothing else is needed.

### A service that asks for a client ID and a client secret

Some services cannot register themselves. Their own settings ask the administrator to
type a client ID and a client secret. For these, make the two values on the dashboard:

1. On the dashboard's Access tab, in the **AI apps** card, press **Add an app with a
   client ID and secret**. "Sign-in required" must be running, and the server must have
   been started with a configuration file: without one it keeps its sign-in data in
   memory only, and the app would be gone after the next restart. If a condition is not
   met, the dashboard says so.
2. Type a name (up to 40 characters) and the redirect address the service shows in its
   settings. It must start with `https://`. The dashboard asks you to confirm the
   address, as it does when you allow an app, and allows it in the same step.
3. Copy the client ID and the client secret. **The secret is shown once.** The server
   keeps only a one-way hash of it and cannot show it again. If it is lost, remove the
   app under Connected apps and add it again.
4. In the service's own settings, type:

   | The service asks for | Type |
   |----------------------|------|
   | Server URL | `https://<your address>/mcp` |
   | Authorization URL | `https://<your address>/authorize` |
   | Token URL | `https://<your address>/token` |
   | Client ID and client secret | the two values you copied |

   If the service has a PKCE option, tick it. The service may send the secret in a header
   or in the form; both work. Scopes can stay empty.
5. Connect from the service. The person signs in with a provider and must be on the
   allowed list, as for every app.

An app added this way differs from a self-registered one in four ways:

- **It is never pushed out.** A self-registered app is stored at its first sign-in, and
  the least recently used one is pushed out when one person has 25 apps or the server
  has 200. An app added by hand is stored at once, does not count toward those numbers
  and is never pushed out. Its client ID and secret are typed into the service's
  settings, and the service cannot register it again by itself. At most 20 apps can be
  added by hand.
- **It always has a secret**, and may send it either way: in an `Authorization: Basic`
  header or in the form.
- **It may sign in without PKCE.** If the service sends a PKCE challenge, it is checked
  as for every app. If it sends none, the server accepts the request, because the app
  proves itself with its secret when it exchanges the sign-in code. A self-registered
  app without PKCE is still refused.
- **Its refresh token does not change.** A refresh gives a new access token and the same
  refresh token back, and its 30 days start again. Two refreshes at the same moment both
  work.
  - Why: some services ask for a fresh token often, and may start two sign-ins at once. A
    refresh token that changed on every use would sign them out.
  - Why it is safe: changing the token protects an app that has no secret. A stolen
    refresh token of an app with a secret cannot be used without the secret.
  - A refresh that is refused because the person or the redirect address is no longer
    allowed ends that token. The person signs in again once they are allowed.

Everything else is the same for both kinds. The person still signs in with a provider
and must be on the allowed list, the consent page is shown (it says that the operator
added the app in this server's dashboard, so that a person can tell it from another app
that gave itself the same name), the redirect address is checked again every time a
token is used, and access tokens last one hour. "Sign out everyone" and removing the
app end its tokens at once. Removing the app does not take its redirect address off the
allowed list; remove it under AI apps if nothing else uses it.

### What the service must be able to reach

- `/mcp` and `/token`: called by the service's own computers.
- `/authorize`, and each provider's `/oauth/<id>/callback`: opened by the person's
  browser.

A firewall or an address allowlist in front of the server must let these through (see
[Firewalls](#firewalls)). A service may not publish the addresses it calls from. Then an
allowlist cannot name them, and sign-in is what protects the server.

### In the service

- **Read-only marks.** Every tool arrives marked as read-only or not. Some services ask
  you to confirm each call to a tool that is not read-only, and do not ask for the tools
  that only read. The tools marked ✎ in [Tools](#tools) change files.
- **Tools may start switched off.** A service may show the tools of a new connection as
  switched off until an administrator enables them. Enable the ones you want.
- **Fewer enabled tools work better in some services.** Some services reach their tools
  less reliably when many are enabled at once. The 14 tools of the `compat` category
  repeat other tools under the reference server's names, except `read_media_file`, the
  image viewer, which has no other name. To leave them out, list the other categories
  under `[tools] enable` (the "Core + formats" profile in
  [Tool categories](#tool-categories) is exactly that), or switch `compat` off on the
  dashboard's Tools tab.

### If it does not connect

The server's access log shows every request the service makes: the method and path, the
status, the `Origin` and `MCP-Protocol-Version` headers, and whether an `Authorization`
header came with it (never its value). For each call it also shows the name of the call
(`initialize`, `tools/list`, `tools/call`), and for `initialize` the protocol version and
the client's name. Read it on the dashboard's Logs tab (file logging must be on; see
`[logging] log_dir`) or on the console. A request that never shows up was stopped before
it reached the server, usually by a firewall or a wrong address.

---

## Connecting Claude and Gemini

Step by step, for the two web-based AI services this server is in use with. Both were
in use with version 0.7.5 on 2026-12-27. The services change their pages often: where a
step differs from what you see, follow the service's own page, linked in each part. For
any other service, see [Connecting AI services](#connecting-ai-services).

| | Claude | Gemini |
|---|--------|--------|
| Who sets it up | each person; on Team and Enterprise plans an owner first | an administrator, in Google's admin console |
| How the server knows the app | the app registers itself, and you allow it on the dashboard | a client ID and a secret that you make on the dashboard |
| Redirect address | `https://claude.ai/api/mcp/auth_callback` | `https://vertexaisearch.cloud.google.com/oauth-redirect` |
| Where the calls come from | addresses that Anthropic publishes | addresses that Google does not publish |

### Before you connect either

Both services call the server from their own computers, over the internet. The server's
side is the same for both. In this order:

1. **Build and configure.** Build the program and write a configuration file with the
   folders the tools may reach ([Install](#install)).
2. **Run it over HTTP**, on your own computer first ([Run over HTTP](#run-over-http)).
3. **Link your browser to the dashboard** ([Linking a browser](#linking-a-browser)).
4. **Switch sign-in on.** On the dashboard's Access tab, set the public address, add a
   sign-in provider and choose "Sign-in required"; the first-run guide there walks
   through it ([Sign-in modes](#sign-in-modes), [Sign-in providers](#sign-in-providers)).
   Restart the server.
5. **Only then make it public.** Put a tunnel or a reverse proxy in front, so that the
   server has an `https://` address ([Run over HTTP](#run-over-http)). A server without
   sign-in or a token is open to everyone who can reach it.
6. **Allow yourself**, and anyone else who will connect
   ([Allowing people](#allowing-people)).
7. **Keep it running** as a service
   ([Running as a Windows service](#running-as-a-windows-service)).

Below, `https://mcp.example.com` stands for your server's public address.

### Claude

Claude registers itself with the server, so there is no client ID to make. Anthropic's
page says that Anthropic's computers make the calls, not your device, in a browser, in
the desktop app and in the mobile apps alike, and that they reach a server only on the
standard HTTPS port, 443.

1. In Claude, open **Customize**, then **Connectors**. Press **Add** and choose the
   custom connector. On a Team or Enterprise plan an owner does this under Organization
   settings, Connectors.
2. Type the server's address, `https://mcp.example.com/mcp`, and continue. Check the
   name. Where the form asks for a sign-in method, choose OAuth; where it asks how
   Claude identifies itself, choose automatic registration. Add the connector.
3. Press **Connect**. The first attempt is refused: Claude's redirect address is not
   allowed yet.
4. On the dashboard's Access tab, Claude is now under **Requests**. Press **Allow**. The
   dialog shows the redirect address. At the time of writing it is
   `https://claude.ai/api/mcp/auth_callback`. Check that the host is `claude.ai`, and
   confirm ([Approving AI apps](#approving-ai-apps)).
5. Connect again in Claude. Sign in at your provider, tick the box on the consent page
   and press **Allow**.
6. In a chat, press **+**, then **Connectors**, and switch the connector on.

Anthropic publishes the addresses these calls come from
([IP addresses](https://platform.claude.com/docs/en/api/ip-addresses)). A firewall in
front of the server can therefore keep `/mcp`, `/token` and `/register` to those
addresses, as long as people's browsers still reach the sign-in pages
([Firewalls](#firewalls)).

Anthropic's page:
[Get started with custom connectors using remote MCP](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp).

The Claude desktop app and Claude Code can also start the server themselves, on the
same computer, with no tunnel and no sign-in. That is the local connection of
[Connect an MCP app](#connect-an-mcp-app).

### Gemini

This is Gemini as a company uses it: the app at `enterprise.gemini.google.com`, set up
in Google's admin console at `gemini.admin.google.com`. An administrator adds the server
once, and each person then connects.

**Use version 0.7.5 or later.** Earlier versions refuse a sign-in whose `state` is
longer than 512 characters, and Gemini's is reported to be longer
([Upgrading from 0.7.4](#upgrading-from-074)).

Gemini does not register itself. You make a client ID and a secret for it on the
dashboard and type them into Google's form
([A service that asks for a client ID and a client secret](#a-service-that-asks-for-a-client-id-and-a-client-secret)).

1. **On the dashboard**, Access tab, **AI apps** card, press **Add an app with a client
   ID and secret**. Type a name, and as the redirect address
   `https://vertexaisearch.cloud.google.com/oauth-redirect`, which Google's page gives.
   Check that the host in the dialog ends in `google.com`, and confirm. Copy the client
   ID and the secret. The secret is shown once.
2. **In Google's admin console**, open **Library**, then **Connectors**, and press
   **Add MCP Server**. Fill in:

   | Field | Value |
   |-------|-------|
   | Name | a name people will recognise; they search for it later |
   | Server URL | `https://mcp.example.com/mcp` |
   | Authentication | OAuth 2.0 |
   | Client ID, Client secret | the two values from the dashboard |
   | Authorization URL | `https://mcp.example.com/authorize` |
   | Token URL | `https://mcp.example.com/token` |
   | Scopes | empty |
   | Enable PKCE Support | ticked |
   | Use HTTP Basic Authentication | either way; it was left unticked |

   Type the addresses without a `/` at the end.
3. Press **Verify**. A window opens: sign in at your provider, tick the box on the
   consent page and press **Allow**. When the form shows "Verified", press **Create**.
   The connector's row then shows how many tools Gemini found.
4. **Decide what Gemini may do without asking.** **Manage access** on the connector's
   row sets a level for each tool. By Google's page, **Allow** runs the tool without
   asking, **Ask** waits for the person's approval, and **Block** switches it off. (The
   console also offered "Allow if safe", which that page does not explain.) When this
   was tried, every tool started on Allow, the tools that change files included (✎ in
   [Tools](#tools)), and a task wrote and deleted files without a prompt. Set those
   tools to Ask if you want a say first.
5. **Each person connects once.** In the Gemini app, open **Customize**, then
   **Connectors**. A server added this way is listed under "Other", which shows only
   its first few entries, so search for the name. Press **+**, then **Connect**, sign in
   if asked, and press **Allow** on this server's consent page. The person must be on
   this server's allowed list ([Allowing people](#allowing-people)).
6. After that the connector is on for new tasks. The mobile app uses the same
   connection: a task continued from a phone called the tools as well.

Three cautions. The first two are from Google's page:

- Under Manage access, **"Turn off connector" removes a server added this way from the
  list for good.** It is not a switch. To use the server again, you add it again.
- **Changing the server URL or an OAuth field after Verify resets the verification.**
  Check the values before you press Verify.
- **Google's pages give no list of the addresses these calls come from**, and a Google
  codelab says that they come from a shared pool that changes. A firewall in front of
  the server cannot allow them by address. Some firewalls can match Google's networks by
  their AS numbers instead. That also lets in every customer of Google's cloud, so it
  keeps out noise and nothing more. Sign-in is what protects the server
  ([What the service must be able to reach](#what-the-service-must-be-able-to-reach)).

Not tried: a picture (`read_media_file`) in Gemini, and a second person. One person,
the administrator, connected.

Google's pages:
[Set up a custom MCP server connection](https://docs.cloud.google.com/gemini-enterprise/client/team/admin/custom-mcp-server)
and, for the tool levels,
[Connect Google apps and third-party data](https://docs.cloud.google.com/gemini-enterprise/client/team/admin/manage-connectors).

### If something goes wrong

- **Nothing arrives.** The server's access log shows every request that reached it
  ([If it does not connect](#if-it-does-not-connect)). A request that is not there was
  stopped in front of the server: by a firewall, by bot protection, or by a wrong
  address.
- **"Not on the allowed list" after the sign-in.** The account that signed in is not
  allowed yet ([Allowing people](#allowing-people)).
- **A failed call looks like a success.** In this version a tool that fails, for example
  on a file that is not there, gives the reason in the text of its answer and does not
  set the protocol's error mark. Gemini showed such a call as succeeded. See
  [Known limitations](#known-limitations).

---

## The dashboard

In HTTP mode a second listener serves a dashboard at `http://127.0.0.1:9787/dashboard`
(`[server] control_bind`). It is only reachable from your own computer and is never
meant to go through a tunnel. Only a browser that you have linked can use it; the first
time, link it as described below. **Type or paste the address into your browser's
address bar** (or use a bookmark). A link on a web page — including this README viewed
on a website — is refused on purpose. Six tabs:

| Tab | What it is for |
|-----|----------------|
| **Overview** | Is the server healthy? Requests, errors, average response time, calls in progress and memory, with small trend lines; a response-time chart you can compare with today and the last 7 days; a live feed of tool calls (file names only, never contents); the connection path. |
| **Access** | Who and what may connect: sign-in mode and public address, sign-in providers, **Requests** from AI apps waiting for approval, allowed AI apps and connected apps, apps with a client ID and secret for services that ask for one, people and invite links, the access token for header-based apps, firewall help, "Sign out everyone", and reset to the configuration file. A first-run guide walks through setting up sign-in. |
| **Tools** | Switch tools and categories on or off while the server runs (saved in `surgicalfs-state.json`). Read-only mode cannot be overridden here. |
| **Usage** | Where the tokens go: the tool list versus tool results, and bytes and estimated tokens per tool and per folder. Today / 7 / 30-day history and downloads need file logging. |
| **Logs** | Turn file logging (logs plus usage history) on or off — applies after a restart — and read or download log files. |
| **Settings** | The folders the tools can reach, chosen in a tree (applies at the next restart); file size limits (live); dashboard refresh rate and feed length (saved in the browser); this browser and the dashboard key ("Forget this browser", "Unlink all browsers"); and server facts. |

Restart and Stop sit in the header. When a change needs a restart, a bar lists what is
waiting and offers **Restart now**.

### Linking a browser

The dashboard page holds no secret. A browser is linked to it once, with the
**dashboard key**: a random key the server makes at its first start over HTTP and keeps
in `surgicalfs-dashboard.key`, next to the configuration file.

1. On the computer that runs the server, run the program with `--dashboard-link` and
   the same configuration as the server (a server that was started with folders and no
   configuration file is asked with the same folders):

   ```bash
   surgicalfs-mcp --dashboard-link --config /path/to/surgicalfs.toml
   ```

   It prints these two lines (and a short hint on the error output) and ends:

   ```text
   Dashboard address: http://127.0.0.1:9787/dashboard
   Key to paste: <the key>
   ```

   It starts no server and changes nothing. Run it as an account that can read the key
   file (see [Who can read the dashboard key](#who-can-read-the-dashboard-key)). The
   address is the one the server really listens on, written as numbers.
2. Open that address in the browser you want to link, and paste the key (or everything
   the command printed) into the box the page shows. The page turns the key into a
   signing key that no page's script can read back out, keeps that in this browser's
   storage for this address, and drops the text. From then on, opening the address is
   enough. (The browser writes that storage into its profile folder, so a program that
   runs as you and can read that folder can read the key; see "Known limitations".)

The key is never part of an address (an address stays in the browser's history) and is
never sent from the browser. To get the control token of a server start, the page asks the
server for a one-time question (a *nonce*) and answers it with a **proof** that only the
holder of the key can make. The server checks the proof and gives the token. The token is
kept in memory only. After a restart the page asks again by itself, and nothing reloads.

The page links a browser, and keeps and uses a key, **only at the server's own address**:
the one the server prints, as numbers. Opened under another name (`localhost`), it shows
that address and asks for no key, because a name can lead a browser to another program on
this computer.

A browser that is not linked shows one card: what the page is, the command that prints
the address and the key, and a box to paste the key into. If the browser keeps a key that
the server does not accept (the key was changed, or this is another server), the page
says so and offers to forget it; it deletes nothing by itself. If the key is the one the
command just printed, restart the server: its key file was changed while it ran, or it
could not save its key, and its log says which.

In **Settings → This browser and the dashboard key**:

- **Forget this browser** removes the key from this browser. The card shows which key
  this browser keeps (a short mark, for example `1a2b3c4d`, the same one a second tab
  shows).
- **Unlink all browsers** makes a new key **and a new control token**. Every browser is
  unlinked, **this one too**: the answer carries neither the new key nor the new token,
  and the page shows the link card again. To link a browser again, run
  `--dashboard-link` and paste the new key. Every open page is cut off at once (its live
  feed ends and its token no longer works).

The key is a secret: keep it as private as a password. Browsers keep data per address, so
a browser is linked for the address the server listens on; if you change `control_bind`
(or the port), link it again. A browser that offers no cryptography on the address, or
does not let pages keep data, still links, but only for as long as the tab is open: link
it again each time (the card says so).

### Choosing the folders in the dashboard

**Settings → Folders the tools can reach** shows which folders the tools may use and lets
you change them without editing the configuration file.

- **Now** lists the folders this run uses and where the list came from: the
  configuration file, the dashboard, or the command line. A folder that is not there
  shows "not found".
- **After the restart** is the list you are editing. It marks in words what the list adds
  to the folders running now, and what it takes away.
- The **tree** under them starts at your drives (or at `/`) and opens one level at a
  time. Tick a folder to allow it and everything inside it.
  - A folder inside a ticked one shows ticked and greyed, with the folder that allows it.
  - A folder that cannot be allowed says why.
  - A link is shown with where it leads. The server never opens a link or walks through
    it. **Add the folder this leads to** adds the folder the link points at. It is offered
    only for a link that the server follows on this computer. A link that leads to another
    computer says so, and so does a link written in a form the server does not follow. For
    both, add the folder by its own path.
  - A folder in which a disk is mounted is an ordinary folder, shown and opened like any
    other.
  - The tree judges a path from its text and from the links in it. It refuses a path that
    goes through a link at any part.
  - A folder with more than 2,000 folders in it shows the first 2,000. A name that the
    server had to clean (hidden characters) says so.
- **Add a folder by its path** is for a folder the tree does not show, for example one on
  another computer. When you press **Add**, the server looks at the path to find out what
  it is. For a path on another computer it connects there, as its own account, at that
  moment: before any warning is shown.
- **Save** asks the server to check the list. It then shows the server's own answer before
  anything is written: what is added and taken away, the full paths, and every warning.
  **Discard changes** drops what you changed on this page.

**A change applies when the server restarts.** The running folders never change while the
server runs. The bar at the top says "allowed folders" and offers **Restart now**.

**Where the list is kept.** The dashboard's list takes the place of the configuration
file's list for as long as it exists. It holds for every start with that configuration
file, over HTTP or over stdio (a server without a dashboard follows it too).

- It lies in the folder that the configuration file's path was given in, next to the other
  settings files. Its name is made from the configuration file's name:
  `<configuration file name>.folders.json` (for `surgicalfs.toml`:
  `surgicalfs.toml.folders.json`). A second configuration file in the same folder has a
  list of its own.
- The name is taken from the configuration file's real name, so another spelling of the
  same path (another letter case, a closing dot, a short name) gives the same list.
- It is not a secret. It is as protected as the folder it lies in: everyone who may create
  files in that folder can set the allowed folders, as with the other settings files there.
- The configuration file itself is never changed.

**Back to the config file** removes the saved list. After the next restart the
configuration file's list applies again. The server reads the configuration file as it is
on disk at that moment. It **refuses to go back (and removes nothing) while it would not
start from that file**: when the file cannot be read, lists no folder, or names a folder
that cannot be found. The page shows the same: the button waits, with a sentence beside
it. Correct the configuration file, or keep the dashboard's list.

What the dashboard **refuses** to allow:

- A folder that is, or holds (at any depth), the server's own program, its configuration
  file or the folder of its settings files (the dashboard key, the sign-in files). A tool
  could then replace the program or read the keys. When the configuration file is reached
  through a link, both the folder the settings files really lie in (beside the link) and
  the real file's own folder are protected. A folder beside them is allowed.
- A path that does not exist, is not a folder, or is not a full path. A path that names a
  device, a raw system path, or a volume that has no drive letter. A path with a `.` or
  `..` part (write the path without them).
- A link that leads to another computer. The path is walked part by part without following
  anything: a link is read, and a link that stays on this computer is followed. A link
  whose target is on another computer or on a network drive is refused with the target
  shown, and nothing there is opened, as long as the server can look at every part of the
  path. A part it cannot look at is refused too (a link it may not read could lead
  anywhere). So is a link written in a form the server does not follow (a root with no
  drive letter, say). If you mean the folder a refused link leads to, add it by its own
  path.
- More than 100 folders, or a path longer than 4,096 bytes.

A folder that lies inside another folder of the list is left out, because it adds nothing.

The confirm step **warns** about the following and still lets you save:

- the top of a drive (the tools will reach the whole drive);
- a folder on another computer, also on a network drive (the server connected there as its
  own account to look at it);
- a path that went through a link (the warning shows the text you gave and the real folder
  it leads to);
- a folder of the operating system or of installed programs (a tool that can write there
  can change what the computer runs);
- a user's whole profile folder, or a folder inside its settings (settings, saved sign-ins
  and keys are kept there);
- an empty list (the tools will reach nothing).

**Save** writes only what the check answered. If a folder changed after you looked at the
list (for example a link was put in its place), nothing is saved: the list is checked again
and shown again.

**At each start** the server looks at the saved folders again:

- A folder that is gone, is no longer a folder, or now leads somewhere else (a link was put
  in its place) is left out, with a warning in the log and a mark in the dashboard. The
  server starts with the rest, also with none. Then every path is refused.
- If the saved list itself cannot be read (damaged, written by another version, or not an
  ordinary file), the server starts with **no folder at all** and says so in its log and at
  the top of the card. It does not fall back to the configuration file's list, which may be
  wider than the one you chose. The way out: save the list again, or go back to the
  configuration file, or delete the file (the log names it), and restart. Over stdio there
  is no dashboard, so there deleting the file is the way out; or start the server over HTTP
  and save the list there.
- A list written by hand that names a folder holding the server's own program,
  configuration file or settings files still starts. The log has one warning line for each
  such folder, and the "Now" list marks it.
- A server started with its folders on the command line (no configuration file) shows them
  and cannot change them here.

Anyone who can use the dashboard can see folder names anywhere on this computer and widen
what the tools reach. That is why only a linked browser can open it. Read-only mode does
not change any of this: it is about what the tools may do.

### How the dashboard is protected

- It listens on a loopback address only. `control_bind` must be `127.x.x.x:<port>`,
  `[::1]:<port>` or `localhost:<port>` with a port from 1 to 65535; anything else stops the
  server at startup with a message naming the key. A name is bound at the first address
  it gives and at no other (`--dashboard-link` prints that same address). After binding,
  the server checks again that the address it actually got is a loopback address.
- Only a linked browser can use it. The page and its two files hold no secret. The
  dashboard key never travels. The page's script asks `POST /session` for a one-time
  question (a nonce) and answers it with a proof made with the key. Only then does it get
  the control token of this start. A wrong proof, and any other request, gets the same
  short refusal. The server logs refusals at most once a minute, never with a key, a proof
  or a nonce. `POST /session` answers only a request addressed to the server's own numeric
  address.
- The page is only served when you opened it yourself: a typed or pasted address, a
  bookmark, a link opened by another program, or the dashboard reloading itself. A link
  or script on another web page gets a short refusal page ("The dashboard does not open
  from links on other pages…").
- It answers only requests addressed to its own name — `127.0.0.1`, `localhost`,
  `[::1]` or the configured address, on its own port — and refuses changes sent from
  other websites. This stops a web page from reaching it by pointing its own domain at
  your computer (DNS rebinding).
- It cannot be shown inside another page: every reply carries `X-Frame-Options: DENY`
  and a strict `Content-Security-Policy` (no inline scripts, `frame-ancestors 'none'`),
  plus `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`, and
  `Cache-Control: no-store`. The page's script also refuses to run inside a frame.
- Every API call needs a random token, made for each start, plus the header
  `X-SurgicalFS-Ctl: 1`. The token changes at each start, and again at "Unlink all
  browsers". It is written to `surgicalfs-ctl.token` next to the configuration file, for
  scripts that run as the server's own account. A linked browser gets it at
  `POST /session`. The page keeps it in memory only and never stores it in the browser.
  What the browser keeps is the signing key made from the dashboard key. No page's script
  can read that back, but the browser's profile folder holds it all the same (see "Known
  limitations").
- Approving an app always goes through a confirmation that shows where sign-in results
  will be sent.
- For the first second after the dashboard appears — opened, reloaded, or brought
  back with the Back button — a mouse button, finger or key pressed then does nothing,
  however long it is held and whatever happens before it is released. Pressing again
  afterwards works normally. Another page therefore cannot time a double-click so that
  the second click lands on a dashboard control.

What this does not stop: a program that can read the dashboard key file can use the
dashboard, and a program that holds the dashboard's address while the server is down can
show its own page there — see [Known limitations](#known-limitations).

### Who can read the dashboard key

`surgicalfs-dashboard.key` is a private file like the other secret files (see
[Files the server keeps](#files-the-server-keeps-next-to-the-configuration)): on Windows
the account the server runs as, SYSTEM and the Administrators; elsewhere mode `0600`.

On Windows one more account may **read** it: the owner of the folder that holds the
configuration file, as Windows records it. That account gets read access only when it is
an account or a group that is not a built-in one, and not the server's own.

Whoever owns that folder can already replace the configuration, so the key gives them
nothing they did not have. This matters when the server runs as a Windows service
(LocalSystem): the person who owns the configuration's folder can then run
`--dashboard-link` without administrator rights.

When the owner cannot be found out, is a built-in account or group, or cannot be added to
the file's permissions (an account that no longer exists, or a domain account while the
domain cannot be reached), only the server's account and the Administrators can read the
file. The server's log says so at the start that makes the key. An administrator can
always read it.

Elsewhere, run `--dashboard-link` as the account the server runs as, or with `sudo`.

### Control API

Scripts can use the same API as the dashboard. Every route except the three dashboard
files and `/session` — the live feed `/events` included — needs
`Authorization: Bearer <token>` and `X-SurgicalFS-Ctl: 1`. A script that runs as the
server's own account can read the token from `surgicalfs-ctl.token`. A script that runs
under another account (for example, the server runs as a Windows service) reads the
dashboard key from `surgicalfs-dashboard.key`, if that account may read it, and proves
it at `POST /session` (the key itself is never sent). The script asks for a nonce (a
one-time question, good for 60 seconds) and answers it with a proof: HMAC-SHA256 over the
line `surgicalfs dashboard session v1`, a line feed and the nonce, keyed with the key's
text, written as 64 lower-case hex digits.

```powershell
$ctl   = "http://127.0.0.1:9787"
$key   = (Get-Content "<config folder>\surgicalfs-dashboard.key" -Raw).Trim()
$nonce = (Invoke-RestMethod -Method Post "$ctl/session" -ContentType 'application/json' -Body '{"begin":true}').nonce
$hmac  = New-Object System.Security.Cryptography.HMACSHA256 (,[Text.Encoding]::UTF8.GetBytes($key))
$proof = -join ($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes("surgicalfs dashboard session v1`n$nonce")) | ForEach-Object { $_.ToString('x2') })
$tok   = (Invoke-RestMethod -Method Post "$ctl/session" -ContentType 'application/json' -Body (@{ nonce = $nonce; proof = $proof } | ConvertTo-Json)).token
```

| Route | Method | Purpose |
|-------|--------|---------|
| `/dashboard`, `/dashboard.css`, `/dashboard.js` | GET | The dashboard (no authentication, no secret; `/dashboard` itself is refused when another web page opened it). |
| `/session` | POST | No bearer; only at the server's own numeric address (another name gets `403` with that address). `{"begin": true}` → `{"nonce": "…"}` (good for 60 seconds). `{"nonce": "…", "proof": "<64 hex digits>"}` → `{"token": "<control token of this start>"}`. A nonce that is not this start's, is malformed or is over its time gets `400` and `This step is out of date. Begin again.`; a wrong proof, a body with a `key` field and every other body get `401` and `The dashboard key was not accepted.` The key itself is accepted nowhere. A change sent from another website is refused like every change. |
| `/admin/dashboard-key` | POST | `{"action": "new"}` ("Unlink all browsers"): saves a new dashboard key, makes a new control token and writes it to `surgicalfs-ctl.token`, then answers `{"action": "new"}` and nothing else: neither the key nor the token is in the answer (the key leaves its file only through `--dashboard-link`; a script of the server's own account reads the token file). The request is checked again once it has taken its turn: of two sent at once with the same token, one is carried out and the other gets `401`. The old key and the old token are refused from then on, and open `/events` streams end. |
| `/health` | GET | Status, version, uptime, memory, handles. |
| `/ready` | GET | Configuration summary, folder reachability, log and analytics folders. |
| `/metrics` | GET | Request counters, response-time buckets, process figures. |
| `/events` | GET | Live feed of tool calls and health samples (server-sent events; file names only; file names and other text fields cleaned — direction-override and zero-width characters removed, control characters and line separators shown as `?` — and cut to 200 characters). |
| `/admin/tools` | GET, POST | Tool list with descriptions; `{"action": "enable"\|"disable"\|"set", "targets": [...]}` with tool or category names. |
| `/admin/server` | POST | `{"action": "restart"\|"stop"}`. |
| `/admin/auth` | GET, POST | Access-token status, including `restart_required`; `generate` (returns the new token once), `set` (does not echo it), `clear`. Changes apply after a restart. |
| `/admin/logging` | GET, POST | File logging status; `enable`, `disable` (apply after a restart). |
| `/admin/limits` | GET, POST | File size limits; `set`, `reset` (live). |
| `/admin/folders` | GET, POST | The allowed folders. `GET` shows what runs now and what a restart would run. `POST` checks a list, saves it, or removes the dashboard's list (`check`, `save`, `config`). A change applies at the next restart. Details below the table. |
| `/admin/folders/list?path=<full path>` | GET | The folders directly inside one folder (names only, never files; at most 2,000), or, without `path`, the drives (or `/`). Details below the table. |
| `/admin/oauth` | GET, POST | Sign-in settings, apps, people, invites and connected apps; actions such as `set_mode`, `put_provider`, `allow_app`, `add_app_by_hand`, `clear_app_requests`, `create_invite`, `add_person`, `revoke_all`, `reset`. The app request list reports `apps_hidden`, and each connected app (`clients`) has `manual`, true when it was added by hand. Secrets are never returned, except the client secret of a new app, once, in the answer to `add_app_by_hand` (`added_app`), which needs "Sign-in required" running and a server started with a configuration file. |
| `/analytics` | GET | Usage totals for this run, today, 7 and 30 days. |
| `/analytics/export?range=today\|week\|month\|all` | GET | Raw usage history (JSON lines). |
| `/logs` | GET | Log file list and the end of the newest file. |
| `/logs/download?file=surgicalfs.log.YYYY-MM-DD` | GET | One log file (the date must be plain digits). |

**`GET /admin/folders`** answers with these fields:

- `source` (`config`, `dashboard` or `command line`), `can_change` and `why_not`.
- `running`: the folders this run uses, each with `found` and `holds`. `holds` is `null`,
  or `program`, `config` or `settings` when the folder is or holds one of the server's own
  places.
- `left_out`: the saved entries the start left out, each with its `reason`: `not found`,
  `not a folder`, `not a full path`, `leads somewhere else now` or `cannot be looked at`.
- `config`: the configuration file's own list as read at the start. `config_now`: the
  configuration file as it is on disk now (`readable`, `problem`, and each folder with
  `found`; `null` for folders given on the command line).
- `saved`: the dashboard's list, or `null`. Also `saved_unreadable`, `started_unreadable`
  and `restart_required`.
- `max_entries`, `separator`, `ignore_case`, and `protected`: the places that cannot be
  allowed (the program, the configuration file, and the folder of the settings files;
  two entries when the configuration file is reached through a link).

**`POST /admin/folders`** takes one of three actions:

- `{"action": "check", "folders": [...]}` saves nothing. It answers the list as it would
  be saved (`folders`: real paths, an entry inside another dropped), `dropped`, `warnings`
  (`drive`, `share`, `link` with `from`, `system`, `profile`) and `empty`.
- `{"action": "save", "folders": [...]}` checks the same way. It writes
  `<configuration file name>.folders.json` only when the check gives back exactly the
  entries it was sent. It answers as `GET` does.
- `{"action": "config"}` removes that file ("Back to the config file").

A refused list is `400` with the first entry and its reason. `save` and `config` are `409`
while the folders came from the command line (and when there is no configuration file to
keep the list beside). `save` is also `409` when the folders are not as they were checked.
`config` is also `409` while the configuration file could not start the server (its reason
is in the answer). A change applies at the next restart.

**`GET /admin/folders/list?path=<full path>`**:

- A link is listed with `target` (where it leads, as text: it is read, never opened),
  `leaves` (it leads to another computer or a network drive) and `can_add` (the server
  follows it on this computer, so the folder it leads to can be added from here; `false`
  for every folder that is no link). A folder in which a disk is mounted is listed as a
  folder (`link` is false).
- A path on another computer or a network drive, a device or a raw system path, a
  relative path, one with a `.` or `..` part, one with a colon in a part (Windows) and one
  that goes through a link at any part get `400` before anything is opened.
- At most two listings run at once; a third gets `429`.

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
| `surgicalfs-ctl.token` | The control token for this run (scripts that run as the server's own account); written again by "Unlink all browsers" | Yes |
| `surgicalfs-dashboard.key` | The dashboard key a browser is linked with; made at the first start over HTTP, kept across restarts, replaced by "Unlink all browsers" | Yes |
| `surgicalfs-auth.token` | The access token set from the dashboard (overrides `auth_token`) | Yes |
| `surgicalfs-oauth.json` | Sign-in settings from the dashboard, including provider client secrets (overrides `oauth_mode` and `[oauth]`) | Yes |
| `surgicalfs-oauth-store.json` | Token signing key, connected apps, refresh tokens (stored only as hashes) | Yes |
| `surgicalfs-state.json` | Which tools are switched on | No |
| `surgicalfs-limits.json` | File size limits from the dashboard | No |
| `<configuration file name>.folders.json` (for `surgicalfs.toml`: `surgicalfs.toml.folders.json`) | The allowed folders saved from the dashboard. While it exists it takes the place of that configuration file's list, for every start with it, over HTTP or stdio (applies at a restart). See [Choosing the folders in the dashboard](#choosing-the-folders-in-the-dashboard) | No |
| `surgicalfs-logging.json` | File logging on/off from the dashboard | No |

Files that hold secrets are private from the first byte:

- On Windows only the account the server runs as (Modify), SYSTEM and Administrators
  (Full) can open them, with no inherited permissions. Elsewhere they have mode `0600`.
- The dashboard key file may also be read by the owner of its folder (see
  [Who can read the dashboard key](#who-can-read-the-dashboard-key)).
- If the permissions cannot be set, nothing is written.
- A secret file written by an older version keeps its old permissions until it is next
  rewritten.
- Keep all of these files out of version control.

When a file of the dashboard cannot be written or read:

- `surgicalfs-ctl.token` cannot be written at start-up: this is logged and the server
  keeps running. The dashboard still works.
- The dashboard key cannot be saved: this is logged too, and the server keeps running.
  But no browser can be linked until the key can be saved.
- A key file that was read and holds no key is replaced by a new key at the start. Every
  browser must then be linked again.
- A key file that cannot be read at all (tried again a few times within a second) is left
  as it is. That start uses a key held in memory, which nobody can read, so no browser can
  be linked until the file can be read. The server then reads the file again whenever a
  browser's proof is refused (at most once every five seconds), and takes the key it
  holds as soon as it can be read. The log says so.

Without a configuration file, the settings files go to a private per-user folder:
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
  and the account. The one exception to PKCE is an app you added with a client ID and
  secret: it may send no PKCE, because it proves itself with its secret when it
  exchanges the code (see [Connecting AI services](#connecting-ai-services)).
- Access tokens are signed and last one hour. Refresh tokens last 30 days, are stored
  only as hashes, change on every use, and a reused old one revokes the whole chain.
  The exception is again an app you added with a client ID and secret: its refresh
  token stays the same, because a stolen one is useless without the app's secret.
  "Sign out everyone" ends every session at once.
- An invite pins one exact account (provider, issuer and the account's permanent id).
  An email entry needs a provider-verified address from a provider with a fixed issuer.
- If the sign-in settings are broken or unreadable, the server refuses all sign-ins and
  tokens rather than falling back to something weaker.
- The provider's identity token is accepted because it comes straight from the
  provider's token endpoint over TLS (as OpenID Connect allows); its signature is not
  checked separately.

**A server with no access token and no sign-in**

Such a server asks nobody who is calling. A web page you open in a browser on the same
computer can send it tool calls without asking you, to write or delete a file for one.
A browser says which site a page is from in an `Origin` header on every request a page
sends; a program that is not a browser sends none. So this server refuses requests from
web pages it does not know:

- A request with no `Origin` header is served as before.
- A request with an `Origin` header is served only when the origin is a page from this
  computer (`http` or `https`, host `127.0.0.1`, `localhost` or `[::1]`, any port), the
  server's own public address, or an entry of `[server] allowed_origins`. It must also
  say that its body is JSON (`Content-Type: application/json`), so that a page from
  this computer cannot send plain text that the server would read as JSON. Any other
  request with an `Origin` header, an origin of `null` included, gets `403` with the
  words `Origin not allowed.` Nothing of it is read or run.
- A server that asks for an access token or for sign-in does not look at `Origin`. A
  web page cannot know the token, and the check must not get in the way of an app that
  sends an `Origin` of its own. "Open, no sign-in" (`auto_approve`) counts as asking
  for nothing, because `/mcp` does not check its tokens.
- An app whose origin is not an `http` or `https` address (a browser extension, the
  built-in page of a desktop app) cannot be listed. To use an open server, such an app
  needs an access token.

This does not make an open server safe: any program that can reach it can still use it.
Use sign-in or an access token.

**The dashboard** has its own protections. It listens on this computer only, checks the
address and origin of every request, cannot be shown inside another page, is served only
to a navigation you made yourself, and is usable only from a browser that you linked with
the dashboard key. Every call also needs a per-start token and a custom header. This
matters because the dashboard can change which folders the tools reach (see
[Choosing the folders in the dashboard](#choosing-the-folders-in-the-dashboard)). The
full list of protections is in
[How the dashboard is protected](#how-the-dashboard-is-protected). The live feed never
shows file contents, search patterns or replacement text.

### Known limitations

- **The dashboard trusts whoever holds the dashboard key.**
  - A program that can read `surgicalfs-dashboard.key` (see
    [Who can read the dashboard key](#who-can-read-the-dashboard-key)) can use the
    dashboard and change sign-in settings. So can a program that runs as the server's own
    account (it can read `surgicalfs-ctl.token`).
  - A web page's script cannot read the key out of a linked browser's storage. But the
    browser writes that storage into its profile folder, so a program that runs as you
    and can read that folder can read the key from it.
  - On a usual install, every program that runs under your account can read the key,
    from its file or from the browser's profile folder.
  - "Unlink all browsers" ends every session at once: a new key and a new control token.
  - Do not run the server on a shared computer, or next to containers or sandboxes you
    do not trust.
- **The key passes through the clipboard when you paste it.** Windows' clipboard
  history, and its sync when that is on, keep what was copied. After linking a browser,
  clear it: press Win+V and choose "Clear all".
- **A program that holds the dashboard's address while the server is down can show its
  own page there.**
  - If you open the dashboard at that moment (a restart takes a few seconds), you see that
    program's page.
  - It cannot read the key a linked browser keeps, because no page can read it back out of
    the browser, and a proof it is given opens nothing at the real server.
  - But it can show a false page and ask you to paste the key into it. While its page
    stays open, it can use this browser's link once the real server is back.
  - Nothing but an address that only the server can hold would close that, and on Windows
    a port cannot be reserved for one account.
  - So open the dashboard by typing its address as printed (numbers), and paste the key
    only into a page you opened that way.
- **Settings files are as protected as the folder they lie in.** Everyone who may create
  files in the configuration file's folder can set the server's settings, as with the
  other settings files there. That includes the allowed folders: the dashboard's list of
  folders sets the boundary of what the tools reach. The server does not check who owns a
  settings file when it starts. Keep that folder to the account that runs the server.
- **A folder reached through another system's view of the disk is not recognised as one
  of the server's own places.** On Windows, a folder seen through WSL (`\\wsl$\...`) that is
  the server's program, configuration file or settings folder is not found by the check
  that refuses them. Do not allow such a path.
- **No rate limiting.** Floods of requests are not throttled; use your tunnel's or
  proxy's rate limits.
- **The Requests list can be kept full by strangers.** A flood of fake connection
  attempts can fill it, so a real app's request is only counted as hidden. Add the
  app's address by hand (Access → AI apps → Add manually), or put rate limiting in
  front of the server.
- **Email entries are not tied to one account.** If the provider later gives that
  address to another account, that account gets in. Invites pin the exact account.
- **Microsoft and GitHub sign-in** have only been tested against simulated providers.
- **Linux: tested, but not yet run as a service.** On Linux (x86-64) 0.7.6 builds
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
- **A tool call that fails is not marked as failed.** The answer gives the reason in its
  text (for example `FILE_NOT_FOUND`) and does not set the protocol's error mark, so an
  AI app may show the call as succeeded.
- **`directory_list` shows only the start of a large folder.** Its reply is cut at the
  reply limit (`[response_budget] max_response_lines`, 200 lines by default), which is
  about 28 entries. The cut reply has lost its count, is no longer valid JSON, and ends
  with a note that points to `file_read_lines`, which cannot continue a listing. While
  ignored entries are skipped (the default), it also lists one level more than `depth`
  asks for. For a large folder use `directory_tree` with `depth` 1 or `list_directory`,
  which write one short line per entry, or narrow the listing with `globs`.
- **Restarts forget in-progress sign-ins:** unused invites, and apps that registered
  but never finished connecting (they register again).
- **`auto_approve` is not authentication**, and a server with `oauth_mode = "off"` and
  no `auth_token` is open to anyone who can reach it. From 0.7.3 on, such a server refuses
  web pages of other sites (see [Security model](#security-model)); a program that can
  reach it is still served.

---

## Upgrading from 0.7.5

Replace the program and restart it. Nothing in your settings or saved files changes,
and a linked browser stays linked.

What changes: `json_mutate` no longer changes a place that nobody named.

- **Every operation needs a `query`.** Up to 0.7.5, an operation with no `query`, or an
  empty one, meant the whole document: a `set` replaced the whole file. It is now refused
  with `query is required (use "$" to mean the whole document).` To mean the whole
  document, send `"query": "$"`.
- **A path with `..` is refused.** Up to 0.7.5, `$..price` was read as `$.price`, and it
  changed or deleted the top-level `price`. Name each step, such as `$.items[0].price`.
  Two dots inside brackets are part of a key: `$['a..b']` still names the key `a..b`.
- **A path that is only `.` or `$.` is refused.** It meant the whole document. Use `$`.

The reply marks a refused operation with `"success": false` and says why. The other
operations of the same call are still applied. As before, the file is then written back
in the tool's own layout (re-indented, keys sorted). That happens even when every
operation was refused; the file's values are then unchanged.

## Upgrading from 0.7.4

Replace the program and restart it. Nothing in your settings or saved files changes,
and a linked browser stays linked.

What changes: a sign-in may carry a longer `state`. An AI service that starts a sign-in
sends a value named `state` and gets it back unchanged at the end. Up to 0.7.4 the
server refused a `state` longer than 512 characters with the page "Invalid state
parameter", before the sign-in began. Some AI services send several thousand
characters. The limit is now 8,192 characters. The characters that are allowed are the
same (printable ASCII).

With it, the form behind **Continue** on the page a person sees when their account is
not on the list may be up to 64 KiB, because it carries the sign-in with its `state`.
App registration and the token endpoint keep their limit of 16 KiB.

## Upgrading from 0.7.3

Replace the program and restart it. Nothing in your settings or saved files changes,
and a linked browser stays linked.

What changes: the tool list no longer marks optional numbers as required. In 0.7.3
and earlier it did so for four tools: the size and the four crop values of
`read_media_file` and `pptx_image`, and the slide numbers of `pptx_info` and
`pptx_extract`. Up to 0.7.1 a client could send "nothing" (`null`) for them. In 0.7.2
and 0.7.3, where every parameter has one plain type, a client that fills in every
parameter marked as required had to make up a crop to look at a picture. Now only the
path (and, for `pptx_image`, the picture's name) is required for these tools.

**A client that kept the old tool list may need to refresh it**: disconnect and
connect it again, or tell it to reload its tools.

## Upgrading from 0.7.1

The upgrade sections run from the newest to the oldest. Read the section for the version
you have, then every section above it, up to the top. From 0.7.1 that is this section,
then the short [Upgrading from 0.7.3](#upgrading-from-073),
[Upgrading from 0.7.4](#upgrading-from-074) and [Upgrading from 0.7.5](#upgrading-from-075).

**0.7.2 was never published on its own. Its changes are part of 0.7.3.** So if you have
0.7.1 (the last version published before 0.7.3), you get both sets of changes at once.
This section has three parts: how to update, what came with 0.7.2, and what came with
0.7.3. If you built 0.7.2 yourself, you need the first and the last part.

### How to update

1. **Replace the program and restart it.** Your settings and saved files are kept: apps,
   people and tokens stay, and the files 0.7.1 wrote load as they are. If an app starts
   the server for you (stdio), that is all: restart the app. The dashboard and the key
   below exist only when the server runs over HTTP.
2. **The first restart of a server that runs over HTTP.** Until it restarts, the running
   server is still 0.7.1. It puts its control token into its dashboard page, and 0.7.3
   does not. So for this one restart, use the old way: press **Restart** in the header of
   the dashboard that is open, or, in a script, take the token from that page as before.
   (If you stop the server and start the new program yourself, you need none of this.)
   After the update a script gets the token another way: see
   [Control API](#control-api).
3. **Link your browser.** At its first start the new server makes the dashboard key. Run
   `surgicalfs-mcp --dashboard-link --config <your configuration file>`, open the address
   it prints, and paste the key it prints into the page. See
   [Linking a browser](#linking-a-browser). Do this once for every browser you use for
   the dashboard.

### What came with 0.7.2

1. **Clients may need to refresh their copy of the tool list.** Every tool now says
   whether it only reads, and every parameter has one plain type. A client that kept
   the old list may need to be disconnected and connected again, or told to refresh its
   tools. A client that asked you to confirm every call may now stop asking for the
   tools that only read; tools that change files still ask.
2. **Numbers, yes/no values and lists** sent in another form are accepted: `3.0` or
   `"3"` for 3, `"true"` for true, a list written as JSON text.
3. **`json_mutate`:** `set`, `insert` and `append` need a `value`. Before, a missing one
   wrote `null`. To write `null`, send `"value": null`.
4. **A server with no access token and no sign-in refuses web pages of other sites.**
   Programs are not affected. If you use such a server from a web page of your own, list
   that page's origin under `[server] allowed_origins` (see
   [Security model](#security-model)).
5. **The server's answers follow the MCP specification more closely.** It answers
   `ping`, answers a notification or a reply from the client with `202` and no body,
   and names itself `surgicalfs-mcp` (before, it gave the name of its library). A
   request with no `id` is a notification and runs no tool; 0.7.1 ran it.
6. **New: apps with a client ID and secret**, for AI services that ask for them in
   their own settings. See [Connecting AI services](#connecting-ai-services).

### What came with 0.7.3

1. **The dashboard asks you to link your browser, once.** In 0.7.1 any program on the
   computer could open the dashboard and use it. Now only a linked browser can. See step
   3 above.
2. **Open the dashboard at its numeric address** (`http://127.0.0.1:9787/dashboard`
   with the default settings). Under `localhost` the page only shows that address.
3. **A script that took the control token out of the dashboard page no longer works:**
   the page holds no token. A script proves the dashboard key at `POST /session`, or
   reads `surgicalfs-ctl.token` if it runs as the server's own account. See
   [Control API](#control-api).
4. **One new file** next to the configuration file: `surgicalfs-dashboard.key`. Keep it
   as private as a password. See
   [Who can read the dashboard key](#who-can-read-the-dashboard-key).
5. **`control_bind` with a name** (`localhost:<port>`): the server listens on the first
   address the name gives and stops with a message if that address is taken. Before,
   it moved on to the name's next address.
6. **The allowed folders can be chosen in the dashboard**, in Settings, as a tree with
   check boxes. A list saved there takes the place of `allowed_directories` in the
   configuration file until you choose **Back to the config file**. It applies at the next
   restart, over HTTP or over stdio. Nothing changes until you save a list: with no saved
   list the configuration file's list is used as before. One new file next to the
   configuration file, named after it (`surgicalfs.toml.folders.json`), is not a secret
   and is as protected as its folder. See
   [Choosing the folders in the dashboard](#choosing-the-folders-in-the-dashboard).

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
    own account must get the token another way: since 0.7.3 by proving the dashboard
    key at `POST /session` (see [Control API](#control-api)). Files written by 0.6
    keep their old permissions until they are next rewritten.
17. **PDFs are read by a helper process.** Replies are unchanged, each PDF call takes
    about 30–50 ms longer, one call returns at most 4 MiB of text, and PDFs larger than
    64 MiB are now refused even if `max_pdf_file_size` allows more.

---

## Development

```bash
cargo build              # debug build
cargo build --release    # optimised, stripped release build
cargo test               # the test suite (1263 tests on Windows, 1232 on Linux)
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
├── folders.rs           the allowed folders as the dashboard keeps and checks them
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
| **0.7.6** | **`json_mutate` refuses an operation with no `query`, and a path with `..`.** Up to 0.7.5 such a `set` replaced the whole file, and `$..price` changed the top-level `price`; both reported success. See [Upgrading from 0.7.5](#upgrading-from-075). |
| 0.7.5 | **A sign-in may carry a longer `state`.** Some AI services send a `state` of several thousand characters when a sign-in starts. Up to 0.7.4 the server refused one longer than 512 characters with an error page, before the sign-in began. The limit is now 8,192 characters. See [Upgrading from 0.7.4](#upgrading-from-074). |
| 0.7.4 | **Optional numbers are no longer marked as required in the tool list.** Four tools were affected (`read_media_file`, `pptx_image`, `pptx_info`, `pptx_extract`): a client that sends every required parameter had to make up a crop or a slide range. See [Upgrading from 0.7.3](#upgrading-from-073). |
| 0.7.3 | **A safer dashboard, and the folders chosen in it. Contains everything of 0.7.2.** Only a browser you have linked, once, with a key can use the dashboard: the page holds no secret and the key is never sent (`--dashboard-link` prints it; "Unlink all browsers" ends every link). The folders the tools can reach are chosen in Settings, in a tree with check boxes: the server checks the list and the confirm step shows its answer, a folder that holds the server's own program, its configuration file or its settings files cannot be allowed, and a change applies at the next restart. See [Upgrading from 0.7.1](#upgrading-from-071). |
| 0.7.2 | **Never published on its own: its changes are in 0.7.3.** Works with more AI services. An app can be added in the dashboard with a client ID and secret, for AI services that ask for them in their own settings: it is never pushed out, may sign in without PKCE and keeps its refresh token. Protocol answers follow the MCP specification (`ping`, `202` for notifications, the protocol version named in `initialize`, the server's own name, `offline_access` in the discovery page), every tool is marked read-only or not, and the tool list uses one plain type per parameter. A server with no access token and no sign-in refuses requests from web pages of other sites. See [Upgrading from 0.7.1](#upgrading-from-071). |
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
