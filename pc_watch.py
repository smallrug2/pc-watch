"""pc_watch.py - Cross-platform overnight system sentinel.

By smallrug2. MIT licence.

Purpose: periodic system snapshots (processes, listeners/ports, autoruns
hash, canary tripwire files, hosts-file hash, USB list, thermals, Defender
state on Windows) into CSV logs. An approved baseline is persisted in
--outdir/baseline.json across restarts; use --update-baseline to accept a
new baseline deliberately. Stops when STOP.txt appears in --outdir, or
use --once for a single snapshot.

Canaries: tripwire files are kept on purpose - they are decoys that warn
if something deletes, renames, overwrites or encrypts files. Their
SHA-256 hashes are recorded in --outdir/canary-manifest.json on first
plant. On every start they are verified BEFORE anything is planted:
a missing or changed canary is reported and is NOT silently recreated.
Use --reset-canaries to deliberately re-plant after investigating.

Usage:
    python pc_watch.py --interval 60 --outdir ./watch-logs
    python pc_watch.py --once --outdir ./watch-logs
    python pc_watch.py --interval 30 --canary-dir ./canaries
    python pc_watch.py --once --reset-canaries
    python pc_watch.py --once --update-baseline

Platform: Windows + Linux. psutil optional but recommended.
"""
import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

__version__ = "1.2.3"
__author__ = "smallrug2"

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    psutil = None
    HAS_PSUTIL = False

CANARY_NAMES = ["~$invoice_2024.docx", "~$passwords_backup.txt",
                "~$tax_return_2025.pdf"]


def ts():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def short_hash(s):
    return hashlib.sha256(s.encode("utf-8", "ignore")).hexdigest()[:16]


def hosts_path():
    if os.name == "nt":
        root = os.environ.get("SystemRoot", r"C:\Windows")
        return Path(root) / "System32" / "drivers" / "etc" / "hosts"
    return Path("/etc/hosts")


def log_csv(path, row):
    """CSV primary, JSONL twin always; plain TXT if CSV unsupported/fails."""
    path = Path(path)
    rec = {"timestamp": ts(), **row}
    try:
        new = not path.exists()
        with open(path, "a", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rec.keys()))
            if new:
                w.writeheader()
            w.writerow(rec)
    except Exception:
        try:
            with open(path.with_suffix(".txt"), "a", encoding="utf-8") as f:
                f.write(" | ".join("%s=%s" % kv for kv in rec.items()) + "\n")
        except Exception:
            pass
    try:
        with open(path.with_suffix(".jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, default=str) + "\n")
    except Exception:
        pass


def alert(outdir, level, msg):
    # Full message to CSV; truncation is display-only.
    log_csv(Path(outdir) / "alerts.csv", {"level": level, "msg": msg})
    print("[%s] %s" % (level, msg[:200]))


def result(status, data=None, error=None):
    """Consistent collector result: errors never pose as observations."""
    return {"status": status, "data": data, "error": error}


# ---- collectors: each returns result(status, data, error) ----

def collect_processes():
    """List of {pid, name} instances. Names with spaces stay whole."""
    if HAS_PSUTIL:
        try:
            procs, denied = [], 0
            for p in psutil.process_iter(["pid", "name"]):
                try:
                    procs.append({"pid": p.info.get("pid"),
                                  "name": p.info.get("name") or "?"})
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    denied += 1
            return result("OK" if not denied else "PARTIAL", procs,
                          ("%d inaccessible" % denied) if denied else None)
        except Exception as e:
            return result("ERROR", None, str(e))
    if os.name == "nt":
        try:
            r = subprocess.run(["tasklist", "/FO", "CSV", "/NH"],
                               capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                return result("ERROR", None, r.stderr.strip() or "tasklist failed")
            procs = []
            for row in csv.reader(r.stdout.splitlines()):
                if len(row) >= 2:
                    try:
                        pid = int(row[1])
                    except ValueError:
                        pid = None
                    procs.append({"pid": pid, "name": row[0]})
            return result("OK", procs)
        except Exception as e:
            return result("ERROR", None, str(e))
    if Path("/proc").is_dir():
        procs = []
        for pid in os.listdir("/proc"):
            if pid.isdigit():
                try:
                    name = Path("/proc/%s/comm" % pid).read_text(
                        encoding="utf-8", errors="ignore").strip()
                    procs.append({"pid": int(pid), "name": name})
                except OSError:
                    pass
        return result("OK", procs)
    try:
        r = subprocess.run(["ps", "-eo", "pid=,comm="],
                           capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            return result("ERROR", None, r.stderr.strip() or "ps failed")
        procs = []
        for line in r.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                procs.append({"pid": int(parts[0]), "name": parts[1].strip()})
        return result("OK", procs)
    except Exception as e:
        return result("ERROR", None, str(e))


def collect_listeners():
    """Complete sorted list of listening TCP endpoints (addr:port)."""
    if not HAS_PSUTIL:
        return result("UNAVAILABLE", None, "listeners need psutil")
    try:
        eps = sorted({"%s:%s" % (c.laddr.ip, c.laddr.port)
                      for c in psutil.net_connections("tcp")
                      if c.status == "LISTEN" and c.laddr})
        return result("OK", eps)
    except Exception as e:
        return result("ERROR", None, str(e))


def collect_net():
    if not HAS_PSUTIL:
        return result("UNAVAILABLE", None, "connections need psutil")
    try:
        seen = set()
        for c in psutil.net_connections("tcp"):
            if str(c.status).upper() == "ESTABLISHED" and c.raddr:
                try:
                    pname = psutil.Process(c.pid).name() if c.pid else "?"
                except Exception:
                    pname = "?"
                seen.add("%s %s:%s" % (pname, c.raddr.ip, c.raddr.port))
        return result("OK", sorted(seen))
    except Exception as e:
        return result("ERROR", None, str(e))


def collect_temps():
    """Try every source independently; nvidia-smi is always reachable."""
    bits, errors = [], []
    if HAS_PSUTIL:
        try:
            temps = psutil.sensors_temperatures()
            for name, entries in (temps or {}).items():
                for e in entries:
                    bits.append("%s=%s" % (e.label or name, e.current))
            if not temps:
                errors.append("no psutil sensors")
        except Exception as e:
            errors.append("psutil: %s" % e)
    if shutil.which("nvidia-smi"):
        try:
            r = subprocess.run(["nvidia-smi", "--query-gpu=temperature.gpu",
                                "--format=csv,noheader"],
                               capture_output=True, text=True, timeout=30)
            if r.returncode == 0 and r.stdout.strip():
                bits.append("gpu=%s" % r.stdout.strip().replace("\n", "|"))
            else:
                errors.append("nvidia-smi: %s" % (r.stderr.strip() or "no output"))
        except Exception as e:
            errors.append("nvidia-smi: %s" % e)
    # AMD GPUs: amd-smi / rocm-smi (Linux+Windows), Linux hwmon amdgpu
    for tool, args in (("amd-smi", ["metric", "--temperature", "--csv"]),
                       ("rocm-smi", ["--showtemp", "--csv"])):
        if shutil.which(tool):
            try:
                r = subprocess.run([tool] + args, capture_output=True,
                                   text=True, timeout=30)
                if r.returncode == 0 and r.stdout.strip():
                    bits.append("amd_gpu=%s" % r.stdout.strip().replace("\n", "|")[:200])
                else:
                    errors.append("%s: %s" % (tool, r.stderr.strip() or "no output"))
            except Exception as e:
                errors.append("%s: %s" % (tool, e))
            break
    hwmon = Path("/sys/class/hwmon")
    if hwmon.is_dir():
        try:
            for dev in hwmon.iterdir():
                name_f = dev / "name"
                if name_f.is_file() and name_f.read_text(errors="ignore").strip() in ("amdgpu", "radeon", "i915", "xe", "coretemp"):
                    for tf in sorted(dev.glob("temp*_input")):
                        try:
                            bits.append("hwmon_%s_%s=%s" % (name_f.read_text(errors="ignore").strip(), tf.stem, int(tf.read_text()) // 1000))
                        except Exception:
                            pass
        except Exception as e:
            errors.append("hwmon: %s" % e)
    if bits:
        return result("OK", bits, "; ".join(errors) or None)
    return result("UNAVAILABLE", None, "; ".join(errors) or "no thermal source")


def collect_usb():
    if os.name == "nt":
        try:
            r = subprocess.run(["powershell", "-NoProfile", "-Command",
                                "Get-PnpDevice -Class USB -EA SilentlyContinue"
                                " | Where-Object {$_.Status -eq 'OK'} | "
                                "Select-Object -Expand FriendlyName | "
                                "Sort-Object -Unique"],
                               capture_output=True, text=True, timeout=90)
            if r.returncode != 0:
                return result("ERROR", None, r.stderr.strip() or "powershell failed")
            return result("OK", [l.strip() for l in r.stdout.splitlines() if l.strip()])
        except Exception as e:
            return result("ERROR", None, str(e))
    base = Path("/sys/bus/usb/devices")
    if not base.is_dir():
        return result("UNAVAILABLE", None, "USB enumeration not supported on this OS")
    try:
        names = []
        for dev in base.iterdir():
            prod = dev / "product"
            try:
                if prod.is_file():
                    names.append(prod.read_text(encoding="utf-8",
                                                errors="ignore").strip())
            except OSError:
                pass
        return result("OK", sorted(set(names)))
    except Exception as e:
        return result("ERROR", None, str(e))


def collect_defender():
    if os.name != "nt":
        return result("UNAVAILABLE", None, "Defender state is Windows-only")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-Command",
                            "(Get-MpComputerStatus -EA SilentlyContinue)."
                            "RealTimeProtectionEnabled"],
                           capture_output=True, text=True, timeout=60)
        out = r.stdout.strip()
        if r.returncode != 0 or not out:
            return result("UNAVAILABLE", None,
                          r.stderr.strip() or "Defender status unavailable")
        return result("OK", out)
    except Exception as e:
        return result("ERROR", None, str(e))


def collect_autoruns():
    """Sorted persistence entries; caller hashes the complete list."""
    bits = []
    if os.name == "nt":
        try:
            import winreg
            for hive, sub in (
                    (winreg.HKEY_CURRENT_USER,
                     r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
                    (winreg.HKEY_LOCAL_MACHINE,
                     r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run")):
                try:
                    with winreg.OpenKey(hive, sub) as k:
                        for i in range(winreg.QueryInfoKey(k)[1]):
                            n, v, _ = winreg.EnumValue(k, i)
                            bits.append("%s=%s" % (n, v))
                except OSError:
                    pass
        except ImportError:
            return result("UNAVAILABLE", None, "winreg unavailable")
        try:
            startup = (Path(os.environ.get("APPDATA", "")) /
                       "Microsoft/Windows/Start Menu/Programs/Startup")
            if startup.is_dir():
                bits += ["startup:" + p.name for p in startup.iterdir()]
        except OSError:
            pass
        return result("OK", sorted(bits))
    for d in (Path.home() / ".config/autostart", Path("/etc/xdg/autostart")):
        try:
            if d.is_dir():
                bits += [str(d) + ":" + p.name for p in d.iterdir()]
        except OSError:
            pass
    return result("OK", sorted(bits))


def collect_hosts():
    p = hosts_path()
    try:
        return result("OK", sha256_file(p)[:16])
    except FileNotFoundError:
        return result("ERROR", None, "hosts file missing: %s" % p)
    except OSError as e:
        return result("ERROR", None, str(e))


# ---- canaries: verify by hash BEFORE planting, never silently recreate ----

def manifest_path(outdir):
    return Path(outdir) / "canary-manifest.json"


def load_manifest(outdir):
    p = manifest_path(outdir)
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
    return None


def save_manifest(outdir, manifest):
    manifest_path(outdir).write_text(json.dumps(manifest, indent=2),
                                     encoding="utf-8")


def verify_canaries(canary_dir, manifest):
    """Return list of tripped canaries: GONE / CHANGED / UNREADABLE."""
    tripped = []
    for name, meta in (manifest or {}).get("canaries", {}).items():
        p = Path(canary_dir) / name
        if not p.exists():
            tripped.append(name + ":GONE")
            continue
        try:
            if sha256_file(p) != meta.get("sha256"):
                tripped.append(name + ":CHANGED")
        except OSError:
            tripped.append(name + ":UNREADABLE")
    return tripped


def plant_canaries(canary_dir, outdir, reset=False):
    """Plant + record manifest. Returns tripped list found before planting.

    First run (no manifest): plant missing, adopt existing, record hashes.
    Later runs: verify first; tripped canaries are reported and left
    alone unless reset=True (explicit --reset-canaries).
    """
    canary_dir = Path(canary_dir)
    canary_dir.mkdir(parents=True, exist_ok=True)
    manifest = load_manifest(outdir)
    if manifest and not reset:
        return verify_canaries(canary_dir, manifest)
    canaries = {}
    for name in CANARY_NAMES:
        p = canary_dir / name
        if reset or not p.exists():
            p.write_text("tripwire file - do not delete - %s\n" % ts(),
                         encoding="utf-8")
        canaries[name] = {"sha256": sha256_file(p),
                          "size": p.stat().st_size, "created": ts()}
    save_manifest(outdir, {"canary_dir": str(canary_dir),
                           "canaries": canaries})
    return []


def check_canaries(canary_dir, outdir):
    manifest = load_manifest(outdir)
    if not manifest:
        return ["NO-MANIFEST"]
    return verify_canaries(canary_dir, manifest)


# ---- persistent baseline ----

def baseline_path(outdir):
    return Path(outdir) / "baseline.json"


def load_baseline(outdir):
    p = baseline_path(outdir)
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
    return None


def save_baseline(outdir, baseline, previous):
    baseline_path(outdir).write_text(
        json.dumps({"baseline": baseline, "previous": previous,
                    "saved": ts()}, indent=2), encoding="utf-8")


def observation(snap):
    """Comparable, complete observation from a snapshot (OK sensors only)."""
    obs = {}
    if snap["processes"]["status"] in ("OK", "PARTIAL"):
        obs["proc_names"] = sorted({p["name"] for p in snap["processes"]["data"]})
        obs["procs_n"] = len(snap["processes"]["data"])
    if snap["listeners"]["status"] == "OK":
        obs["listeners"] = snap["listeners"]["data"]  # complete, untruncated
    if snap["hosts"]["status"] == "OK":
        obs["hosts"] = snap["hosts"]["data"]
    if snap["autoruns"]["status"] == "OK":
        obs["autoruns_hash"] = short_hash("|||".join(snap["autoruns"]["data"]))
    return obs


def diff_observations(old, new):
    """Changes between two observations; missing keys = sensor was down."""
    changes = []
    if old is None:
        return changes
    if "proc_names" in old and "proc_names" in new:
        started = sorted(set(new["proc_names"]) - set(old["proc_names"]))
        stopped = sorted(set(old["proc_names"]) - set(new["proc_names"]))
        if started:
            changes.append("processes started: " + ",".join(started))
        if stopped:
            changes.append("processes stopped: " + ",".join(stopped))
    if "listeners" in old and "listeners" in new \
            and old["listeners"] != new["listeners"]:
        changes.append("listeners changed: %s -> %s"
                       % (",".join(old["listeners"]) or "(none)",
                          ",".join(new["listeners"]) or "(none)"))
    if "hosts" in old and "hosts" in new and old["hosts"] != new["hosts"]:
        changes.append("hosts file changed")
    if "autoruns_hash" in old and "autoruns_hash" in new \
            and old["autoruns_hash"] != new["autoruns_hash"]:
        changes.append("autoruns changed")
    return changes


# ---- snapshot ----

def snapshot(outdir, canary_dir):
    """Collect once. Returns (snap, csv_row). Errors stay separate."""
    snap = {
        "processes": collect_processes(),
        "listeners": collect_listeners(),
        "net": collect_net(),
        "defender": collect_defender(),
        "autoruns": collect_autoruns(),
        "hosts": collect_hosts(),
        "usb": collect_usb(),
        "thermals": collect_temps(),
    }
    can = check_canaries(canary_dir, outdir)
    errors = ["%s:%s:%s" % (k, v["status"], v["error"])
              for k, v in snap.items() if v["status"] != "OK"]
    procs = snap["processes"]["data"] or []
    row = {
        "procs_n": str(len(procs)) if snap["processes"]["data"] is not None else "",
        "procs_unique": str(len({p["name"] for p in procs}))
                        if snap["processes"]["data"] is not None else "",
        # Complete values in CSV; truncation happens only on display.
        "listeners": ",".join(snap["listeners"]["data"] or []),
        "net": " | ".join(snap["net"]["data"] or []),
        "defender": snap["defender"]["data"] or snap["defender"]["status"],
        "autoruns_hash": short_hash("|||".join(snap["autoruns"]["data"]))
                         if snap["autoruns"]["data"] is not None else "",
        "canary": ",".join(can) or "ok",
        "hosts": snap["hosts"]["data"] or snap["hosts"]["status"],
        "usb": "|".join(snap["usb"]["data"] or []),
        "thermals": ",".join(snap["thermals"]["data"] or []),
        "errors": "; ".join(errors),
    }
    log_csv(Path(outdir) / "snapshot.csv", row)
    return snap, row


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Cross-platform system sentinel")
    p.add_argument("--interval", type=int, default=60,
                   help="Seconds between snapshots")
    p.add_argument("--outdir", default=str(Path.cwd() / "watch-logs"),
                   help="Directory for CSV logs, baseline, manifest, STOP.txt")
    p.add_argument("--canary-dir",
                   default=str(Path.home() / "Documents"),
                   help="Directory holding canary tripwire files")
    p.add_argument("--once", action="store_true",
                   help="Take a single snapshot and exit")
    p.add_argument("--reset-canaries", action="store_true",
                   help="Deliberately re-plant canaries and reset manifest")
    p.add_argument("--update-baseline", action="store_true",
                   help="Accept current observation as the approved baseline")
    p.add_argument("--version", action="version",
                   version="pc_watch %s" % __version__)
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    if not HAS_PSUTIL:
        print("NOTE: psutil not installed; using stdlib fallbacks "
              "(pip install psutil for full detail)")

    # Verify canaries before planting anything.
    tripped = plant_canaries(args.canary_dir, outdir,
                             reset=args.reset_canaries)
    if tripped:
        alert(outdir, "CRITICAL",
              "CANARY TRIPPED (not recreated; investigate, then "
              "--reset-canaries): " + ",".join(tripped))

    stored = load_baseline(outdir)
    baseline = stored.get("baseline") if stored else None
    previous = stored.get("previous") if stored else None

    snap, row = snapshot(outdir, args.canary_dir)
    obs = observation(snap)
    if baseline is None or args.update_baseline:
        baseline = obs
        alert(outdir, "INFO", "approved baseline saved to %s"
              % baseline_path(outdir))
    else:
        for change in diff_observations(baseline, obs):
            alert(outdir, "ALERT", "vs baseline: " + change)
    save_baseline(outdir, baseline, obs)
    previous = obs

    if args.once:
        for k, v in row.items():
            print("%s: %s" % (k, v[:200]))  # display truncation only
        return 0

    alert(outdir, "INFO", "pc_watch started (interval=%ss)" % args.interval)
    while True:
        if (outdir / "STOP.txt").exists():
            alert(outdir, "INFO", "STOP.txt found, exiting")
            return 0
        time.sleep(max(5, args.interval))
        try:
            snap, row = snapshot(outdir, args.canary_dir)
            obs = observation(snap)
            for change in diff_observations(previous, obs):
                alert(outdir, "ALERT", change)
            # Failed sensors keep their last good value in `previous`.
            merged = dict(previous or {})
            merged.update(obs)
            previous = merged
            save_baseline(outdir, baseline, previous)
            if row["canary"] != "ok":
                alert(outdir, "CRITICAL", "CANARY TRIPPED: " + row["canary"])
            if snap["defender"]["data"] == "False":
                alert(outdir, "ALERT", "Defender RTP OFF")
        except Exception as ex:
            alert(outdir, "ERR", str(ex))


if __name__ == "__main__":
    sys.exit(main())
