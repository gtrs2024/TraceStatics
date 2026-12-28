# How it works

TraceStatics uses **static analysis**: it reads the content of a file and never runs it. This page
follows one file from its arrival to the finished report, and then describes how the tool protects
the evidence and the computer.

```mermaid
flowchart TB
    subgraph main [Main program]
        W[Web interface] --> S[Workspace]
        C[Command line] --> S
        S --> DB[(Cases and custody log)]
        S --> E[(Read-only evidence copies)]
        S --> R[Report]
    end
    subgraph worker [Separate process for each file]
        I[Identify] --> U[Unpack]
        U --> X[Examine]
        X --> F[Findings]
    end
    S -- one file --> I
    F -- list of findings --> S
```

## 1. Intake

The original is opened for reading only. TraceStatics copies it, makes the copy read-only, and
hashes it with SHA-256, SHA-1 and MD5. The hash is calculated twice, once while the copy is written
and once by reading it back, so a faulty copy is never accepted.

## 2. Identification

A file name can say anything, so the type is worked out from the content: known byte sequences
first, then the inner structure. The result is compared with the name. A program called
`invoice.pdf.exe`, or a script that pretends to be a picture, is flagged, and the bytes that prove
the real type are shown.

## 3. Unpacking

Attacks are often packed in layers, such as a macro in a Word document in a PDF. TraceStatics opens
archives, Office documents, attachments, data behind the end of a file, and blocks of encoded text.
Everything it finds is examined like a file of its own, up to six layers deep, and each finding
names its full path through the layers.

Fixed limits keep files in check that expand to an extreme size.

## 4. Examination

| Examiner | What it reads |
|---|---|
| Programs | Imported functions, sections, build date, signature, version details, data after the program |
| Office | Macro code, templates and objects from other places, field commands, hidden sheets |
| PDF | Every object, including compressed ones: scripts, automatic actions, attachments |
| Images | Camera details, GPS, editing software, code inside the details |
| Common checks | Links and addresses, encoded blocks, unusual data, 31 YARA rules |

[What it detects](what-it-detects.md) lists the signs.

## 5. Rating

Each finding is high, medium, low or information, with a written reason. The most serious finding
sets the rating of the file. There is no hidden score: anyone can follow the rating back to one
finding and from there to the bytes that caused it.

TraceStatics says "suspicious" and never "malicious", because reading a file shows what it could
do, while the intent is for the examiner to judge.

## 6. Timeline

The dates of all files in a case are put in order: when they were created, saved, photographed,
built, signed and received. Some combinations cannot all be true, and those are marked:

- A file saved before it was created, or built after it was signed
- A file last changed before its own content was made
- A document dated before the program or format that made it existed
- A camera clock that does not agree with the satellite time in the same photo
- A date later than the moment the file was received

A contradiction questions the dates of a file and does not change its rating.

## 7. Report

Before a report is created, every file is hashed again and the whole custody log is checked. The PDF
then contains the results, the timeline, each finding with its evidence and marked bytes, the
custody log and the method. The conclusion is written by the examiner. The hash of the finished
report goes into the custody log.

## The custody log

Every step is recorded with its time, the person and the details. The hash of each entry covers its
own content and the hash of the entry before:

```mermaid
flowchart LR
    A["Entry 1<br>case created"] -- hash --> B["Entry 2<br>file received"]
    B -- hash --> C["Entry 3<br>analysis completed"]
    C -- hash --> D["Entry 4<br>report created"]
```

Changing, removing or reordering an entry breaks every link after it, and **Check integrity** shows
where. Each report prints the latest hash, so a copy of the report stored elsewhere serves as an
independent reference.

## Protection against hostile files

- Files are never executed, and never opened with the program that they were made for.
- Each file is read in a separate process. If a file jams it, that process is stopped after 60
  seconds and the rest of the program carries on.
- That process has limits on memory and processing time, and cannot start other programs. On macOS
  and Linux it also cannot write data.
- On macOS, the process is also locked in the sandbox of the operating system. It can read the one
  file it examines and its own program files. It cannot read other files, change or delete anything,
  or use the network.
- Names and texts from files are treated as untrusted. Control characters are made visible, and
  links are shown in a form that cannot be clicked.

## Protection of the web interface

- It listens only on `127.0.0.1`, which other computers cannot reach.
- Each start creates a new random key. Only the link shown in the terminal contains it, and requests
  without it are refused.
- Requests under another host name, or sent from another website, are refused.
- The pages load nothing from the internet and contain no inline scripts, which a strict content
  security policy enforces.
- The case database, evidence and reports can be read only by the account that created them.

## Technology

| Part | Used for |
|---|---|
| Python | The whole program |
| FastAPI, Uvicorn and Jinja | The web interface |
| SQLite | Cases, results and the custody log |
| YARA-X | Matching rules |
| oletools and olefile | Macros and older Office formats |
| pikepdf | The structure of PDF files |
| Pillow | Camera details in images |
| Typst | Typesetting the report |
| Typer | The command line |
