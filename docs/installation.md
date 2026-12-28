# Installation

Installing takes about ten minutes and needs the internet. After that, TraceStatics works offline.

## Before you start

| | Requirement |
|---|---|
| Computer | A desktop or laptop with macOS |
| Python | 3.12 or newer |
| Browser | A current version of Chrome, Edge, Safari or Firefox |
| Disk space | About 300 MB, plus the size of the files you examine |

## 1. Check your Python

Open the **Terminal** app and run:

```bash
python3 --version
```

It must say 3.12 or higher. If it does not, install the current version from
[python.org](https://www.python.org/downloads/) and open a new Terminal window.

## 2. Download TraceStatics

On the [project page](https://github.com/gtrs2024/TraceStatics), click **Code**, then
**Download ZIP**, and unpack the file. If you use Git, you can clone the repository instead:

```bash
git clone https://github.com/gtrs2024/TraceStatics.git
```

## 3. Install it

Go to the folder. After downloading the ZIP file, that is usually:

```bash
cd ~/Downloads/TraceStatics-main
```

Create a separate place for the tool, so that it does not mix with your other programs:

```bash
python3 -m venv .venv
```

Install it. This can take five minutes and shows little while it works:

```bash
.venv/bin/pip install .
```

## 4. Check that it works

```bash
.venv/bin/tracestatics version
```

Then open the demo, which contains three cases with harmless files:

```bash
.venv/bin/tracestatics demo
```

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

```bash
export TRACESTATICS_HOME=~/Documents/cases
```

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
