# User guide

The commands on this page are for macOS and Linux. On Windows, write `.venv\Scripts\tracestatics`
in place of `.venv/bin/tracestatics`.

## Start the program

```bash
.venv/bin/tracestatics web
```

Your browser opens by itself. The terminal shows the same link, with a private key in it that is new
each time you start. Keep the terminal window open while you work, and press Ctrl+C there to stop.

To practise first, start `.venv/bin/tracestatics demo`. It opens three made-up cases with harmless
files and keeps them apart from your own.

## Examine files

1. Click **New case** and enter a title and your name.
2. Click **Add files** and choose one or more files of up to 100 MB each. TraceStatics copies and
   hashes them. Your originals stay as they are.
3. Wait a few seconds. The page updates itself as each file is finished.
4. Click a file to see its findings, its bytes, its details and its hashes.

## Read a result

The most serious finding sets the rating of a file. Nothing is added up.

| Rating | Meaning | What to do |
|---|---|---|
| High | A pattern that attacks use and ordinary files almost never do | Do not open the file |
| Medium | Suspicious, with some honest uses | Read the reason and look at the evidence |
| Low | Matters mainly together with other signs | Keep it in mind |
| No signs found | Nothing was noticed | Consider where the file came from before you open it |

Each finding shows what was found, why it matters, when it is harmless, and the exact place: the
position in the file, or the path through its layers, such as a macro in a Word document in a PDF.

Links are shown in a form that cannot be clicked by accident, for example `hxxp://example[.]com`.

**Dates contradict each other** is a separate mark. It questions the dates in a file, not its safety.

## The pages

| Page | What it shows |
|---|---|
| Overview | The files to look at first, and all cases |
| Case | A map of signs, the list of files, and a panel for the selected file |
| File | Every finding with its evidence, the layers inside the file, links, details and hashes |
| Timeline | Every date of the case in order, with contradictions marked |
| Custody log | Every step, who took it and when |

### Filter the list of files

Type words to search names, or use these filters. Several can be combined.

| Filter | Example |
|---|---|
| Rating | `level:high` |
| Kind of file | `type:document` |

### Shortcuts

| Key | What it does |
|---|---|
| D | Switch between light and dark |
| / | Filter the files of a case |
| Cmd+K or Ctrl+K | Search files, filters and actions |

## Create a report

Click **Create report** in a case and write your conclusion in your own words. TraceStatics checks
every file and log entry again and creates a PDF with the results, the timeline, each finding with
its evidence, the custody log and the method. See the [sample report](sample-report.pdf).

The hash of the report is written to the custody log, so a later change to the PDF shows.

## Check that nothing changed

Click **Check integrity** in a case. Every stored file, report and log entry is compared with what
was recorded. If a single byte changed, the page names the file.

## Add your own YARA rules

Put files ending in `.yar` or `.yara` in the folder `rules` inside `.tracestatics` in your home
folder, then analyze the case again. A rule can carry these details, which are shown with its
findings:

```yara
rule invoice_campaign {
    meta:
        title = "Text from the invoice emails of March"
        description = "This sentence was in every document of the campaign."
        severity = "medium"
    strings:
        $text = "Your invoice is attached, please enable editing"
    condition:
        $text
}
```

## Work from the command line

Everything can also be done without the browser:

```bash
.venv/bin/tracestatics case new "Suspicious invoice" --examiner "Your Name"
```

```bash
.venv/bin/tracestatics add TS-2026-0001 path/to/file
```

```bash
.venv/bin/tracestatics analyze TS-2026-0001
```

```bash
.venv/bin/tracestatics report TS-2026-0001 --conclusion "What you concluded"
```

| Command | What it does |
|---|---|
| `web` | Start the web interface |
| `demo` | Open the three demo cases |
| `case new`, `case list`, `case show` | Create and look at cases |
| `add` | Copy, hash and identify files |
| `analyze` | Look for suspicious signs and explain each one |
| `show` | Show everything known about one item |
| `identify` | Run file type detection again on a stored item |
| `timeline` | Show every date of a case, and dates that contradict each other |
| `log` | Show the custody log |
| `verify` | Check that no evidence, report or log entry has changed |
| `report` | Create the PDF report of a case |
| `evaluate` | Run the tool on a set of files whose nature is known, and count the results |
| `version` | Show the installed version |

Add `--help` to any command to see its options.
