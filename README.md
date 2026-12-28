# TraceStatics

**See what a file hides before you open it.**

TraceStatics examines suspicious files without running them and produces an evidence-backed
investigation report in which every finding is traceable to its source. It runs on your own
computer, in your browser or from the command line, and works offline.

[Website](https://gtrs2024.github.io/TraceStatics/) |
[Installation](docs/installation.md) |
[User guide](docs/user-guide.md) |
[How it works](docs/how-it-works.md) |
[What it detects](docs/what-it-detects.md) |
[Sample report (PDF)](docs/sample-report.pdf)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/img/case-dark.webp">
  <img src="site/img/case-light.webp" alt="A case in TraceStatics: a map of signs for seven files, the list of files with their ratings, and the bytes and findings of the selected picture.">
</picture>

## What it does

TraceStatics asks two questions about every file.

**Is it dangerous?**

- Finds out what a file really is from its content, and compares that with its name
- Opens archives, documents and encoded blocks, layer by layer, and examines everything inside
- Reads macros, scripts, automatic actions, links and the functions of Windows programs
- Applies 31 built-in YARA rules, and any rules that you add
- Rates each file high, medium or low, with a reason and an exact position for every finding

**Can you trust its story?**

- Hashes every file on arrival (SHA-256, SHA-1 and MD5) and works on a read-only copy
- Records every step in a custody log in which each entry seals the one before
- Collects authors, dates, software, camera details and GPS positions
- Puts all dates of a case on one timeline and marks those that cannot all be true

The result is a PDF report with the findings, the timeline, the custody log and the examiner's own
conclusion.

## Files it examines

| Kind | Formats | What it reads |
|---|---|---|
| Windows programs | EXE, DLL, SYS and others | Functions, sections, signature, version details, packing |
| Office documents | DOC, DOCX, XLS, XLSX, PPT, PPTX, RTF and their macro and template forms | Macros, remote content, embedded files, hidden sheets, metadata |
| PDF documents | PDF | Scripts, automatic actions, attachments, links, metadata |
| Images | JPEG, PNG, WebP, TIFF, HEIF, SVG and others | Camera, place, edits, hidden code, data behind the picture |
| Archives | ZIP and formats built on it | Every entry, up to six layers deep |
| Scripts, web pages and text | PowerShell, batch, VBScript, JavaScript, Python, HTML and others | Commands, links, encoded blocks |

Every other file is hashed, identified and searched for links, hidden data and YARA matches.

## Supported devices

| | Requirement |
|---|---|
| Computer | A desktop or laptop with macOS, Windows or Linux |
| Python | 3.12 or newer |
| Browser | A current version of Chrome, Edge, Safari or Firefox |
| Disk space | About 300 MB, plus the size of the files you examine |
| Internet | For the installation only |

The automated tests run on all three systems for every change.

## Install

Click **Code**, then **Download ZIP**, unpack it, and open a terminal in the unpacked folder.

| Step | macOS and Linux | Windows |
|---|---|---|
| Create a place for it | `python3 -m venv .venv` | `py -m venv .venv` |
| Install it | `.venv/bin/pip install .` | `.venv\Scripts\pip install .` |
| Open the demo | `.venv/bin/tracestatics demo` | `.venv\Scripts\tracestatics demo` |
| Examine your own files | `.venv/bin/tracestatics web` | `.venv\Scripts\tracestatics web` |

[docs/installation.md](docs/installation.md) explains each step, including updating and removing it.

## Start

Look at the demo first. It has three made-up cases, and all of their files are harmless. Then start
the program for your own files.

Your browser opens by itself. The terminal also shows a link with a private key in it, which is new
each time. Press Ctrl+C in the terminal to stop.

Click **New case**, add files, and read the results. [docs/user-guide.md](docs/user-guide.md)
explains every page, and how to do the same from the command line.

## How it works

```mermaid
flowchart LR
    A[File] --> B[Intake<br>copy and hash]
    B --> C[Identify<br>real file type]
    C --> D[Unpack<br>every layer]
    D --> E[Examine<br>content, YARA, dates]
    E --> F[Rate<br>with reasons]
    F --> G[Report<br>PDF]
    B -.-> L[(Custody log)]
    C -.-> L
    F -.-> L
    G -.-> L
```

Files are never executed. Each one is read in a separate process with a time limit, which passes
back only a list of findings. [docs/how-it-works.md](docs/how-it-works.md) describes every stage
and the design behind it.

## Precautions

| Precaution | Why |
|---|---|
| Examine real malware only in an isolated virtual machine | The samples themselves are dangerous if anyone opens them by accident |
| Add files to a case without opening them first | TraceStatics only reads a file; a double-click can run it |
| Treat a file without findings as unverified, and open it only if you trust its source | A clean result is one part of a decision, together with where the file came from |
| Read the reason and the evidence before you act on a rating | The rating sorts files by urgency; the examiner decides |
| Keep the link from the terminal to yourself, and stop the program when you finish | The link opens your cases |
| Back up the folder `.tracestatics` in your home folder | It holds your cases, copies of the evidence and your reports |
| Keep a printed or separately stored copy of each report | It contains the latest hash of the custody log, for later comparison |
| Examine only files that you are allowed to examine | Files can contain other people's private information |
| Never commit case data to a repository | Evidence belongs only on the examiner's computer |
| Expect an antivirus program to react to the tests and the demo | They contain harmless imitations of attacks |

## Development

```bash
.venv/bin/pip install -e '.[dev]'
```

```bash
.venv/bin/pytest
```

| Folder | Content |
|---|---|
| `src/tracestatics` | The program: intake, analysis, custody log, report and command line |
| `src/tracestatics/rules` | The YARA rules |
| `src/tracestatics/web` | The web interface |
| `tests` | The automated tests |
| `docs` | The documentation and a sample report |
| `site` | The project's website |

Built with Python, FastAPI, SQLite, YARA-X, oletools, pikepdf, Pillow and Typst.
