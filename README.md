# pc_watch

Curated by: smallrug2

License: MIT (see LICENSE file)

A looping PC watchdog for Windows, Linux, and macOS. It takes a
snapshot of your system on a timer, compares it against the last one
and against an approved baseline, and logs anything that changed.
Terminal is the default. There is an optional GUI if you want one.

## What it watches

- Running processes (started and stopped, names kept whole)
- Listening ports
- Autoruns, scheduled tasks, and services drift
- Hosts file hash
- Canary tripwire files (see below)
- Disk space, CPU, and RAM
- Battery and AC power
- Network latency (gateway and 1.1.1.1)
- Failed logins, where the OS lets it read them
- GPU temperature, usage, and VRAM (NVIDIA, AMD, Intel)
- Defender real-time protection status on Windows

Sensors it cannot read say so in an `errors` column. They never fake
a reading.

## The tripwires

pc_watch plants a few decoy files in your Documents folder and
checks them every snapshot. If something encrypts, deletes, or
rewrites them, that gets logged as critical. They are bait for
ransomware, not ransomware. The script does not encrypt, delete,
rename, or send your files anywhere. It only reads system state and
writes its own logs.

Because decoy files look like what ransomware goes after, Defender
may flag this script. A false-positive report has been filed with
Microsoft. If your antivirus complains, read the source first. It is
one file, and it is meant to be read.

## Requirements

Python 3.8 or newer. Standard library only, but it sees more with
psutil:

```
pip install psutil
```

The GUI uses tkinter. It ships with Python on Windows and macOS.
On Linux you may need `python3-tk` (Debian/Ubuntu) or `tk` (Arch).
Terminal mode works without it.

## How to run

One snapshot, then exit:

```
python pc_watch.py --once
```

Keep watching, snapshot every 60 seconds:

```
python pc_watch.py --interval 60
```

GUI dashboard, with Start/Stop buttons and buttons to open the logs:

```
python pc_watch.py --gui
```

Other flags:

```
python pc_watch.py --help
python pc_watch.py --version
python pc_watch.py --update-baseline
python pc_watch.py --reset-canaries
```

`--update-baseline` accepts what it sees right now as the new
normal. `--reset-canaries` deliberately re-plants the tripwires.
A missing or changed tripwire is reported, never quietly replaced.

## Where the logs go

By default, a `watch-logs` folder in your home directory, so it
works no matter where you start the script from. The terminal prints
the exact path on startup, and the GUI has a Log folder button that
opens it. Use `--outdir` to put them somewhere else.

In that folder:

- `snapshot.csv` and `snapshot.jsonl` — every snapshot, both formats
- `alerts.csv` and `alerts.jsonl` — changes and problems only
- `baseline.json` — the approved baseline
- `canary-manifest.json` — tripwire hashes

To stop a running watch, put a `STOP.txt` file in the log folder,
or press Ctrl+C in the terminal, or hit Stop in the GUI.

## Credits

- smallrug2
- If this script helped you, a star on the repo is appreciated.
