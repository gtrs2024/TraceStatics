# Installation

Installing takes about ten minutes and needs the internet. After that, TraceStatics works offline.

## Before you start

| | Requirement |
|---|---|
| Computer | A desktop or laptop with macOS, Windows or Linux |
| Python | 3.12 or newer |
| Browser | A current version of Chrome, Edge, Safari or Firefox |
| Disk space | About 300 MB, plus the size of the files you examine |

## 1. Check your Python

Open a terminal and run the command for your system. On Windows, use the **Terminal** or
**PowerShell** app.

| System | Command |
|---|---|
| macOS and Linux | `python3 --version` |
| Windows | `py --version` |

It must say 3.12 or higher. If it does not, install the current version from
[python.org](https://www.python.org/downloads/), or with the package manager of your Linux system,
and open a new terminal window. Debian and Ubuntu also need the package `python3-venv`.

## 2. Download TraceStatics

On the [project page](https://github.com/gtrs2024/TraceStatics), click **Code**, then
**Download ZIP**, and unpack the file. If you use Git, you can clone the repository instead:

```bash
git clone https://github.com/gtrs2024/TraceStatics.git
```

## 3. Install it

Go to the folder, create a separate place for the tool so that it does not mix with your other
programs, and install it. The last command can take five minutes and shows little while it works.

**macOS and Linux**

```bash
cd ~/Downloads/TraceStatics-main
python3 -m venv .venv
.venv/bin/pip install .
```

**Windows**

```powershell
cd ~\Downloads\TraceStatics-main
py -m venv .venv
.venv\Scripts\pip install .
```

If Windows unpacked the ZIP file into a folder inside a folder, go to the inner one. It is the one
that contains `README.md`.

## 4. Check that it works

Open the demo, which contains three cases with harmless files:

| System | Command |
|---|---|
| macOS and Linux | `.venv/bin/tracestatics demo` |
| Windows | `.venv\Scripts\tracestatics demo` |

Your browser opens. If it does not, open the link that the terminal shows. Press Ctrl+C in the
terminal to stop.

## Update

Download the new version, go to its folder, and repeat step 3. Your cases are stored elsewhere and
stay as they are.

## Where your cases are

| What | Where |
|---|---|
| Your cases, evidence copies and reports | The folder `.tracestatics` in your home folder |
| The demo cases | The folder `.tracestatics-demo` in your home folder |
| Your own YARA rules | The folder `rules` inside `.tracestatics` |

To use another folder, set `TRACESTATICS_HOME` before you start the program:

| System | Command |
|---|---|
| macOS and Linux | `export TRACESTATICS_HOME=~/Documents/cases` |
| Windows | `$env:TRACESTATICS_HOME = "$HOME\Documents\cases"` |

## Remove it

Delete the folder that you downloaded. Your cases stay in `.tracestatics` until you delete that
folder too.

## Common questions

| What you see | What to do |
|---|---|
| `requires a different Python` | Install Python 3.12 or newer, delete the `.venv` folder, and repeat step 3 |
| `no such file or directory` | Go to the TraceStatics folder with `cd` first |
| The port is already in use | TraceStatics is probably open in another window. Otherwise add `--port 8400` |
| "Open TraceStatics with the link shown in its terminal window" | The link is new each time. Copy the current one from the terminal |
