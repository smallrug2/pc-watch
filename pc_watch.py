# pc_watch.py - smallrug2, MIT
#
# Watches a PC overnight and logs what changes: processes, ports,
# autoruns, hosts file, USB, temps, disk/RAM/CPU, battery, ping,
# tasks/services, failed logins, GPU. Logs go to CSV and JSONL.
#
# The canary files are tripwires on purpose. If something deletes or
# encrypts them I want to know, so a tripped canary is reported and
# left alone - never quietly replanted. --reset-canaries replants
# after you have looked at what happened.
#
# Baseline lives in watch-logs/baseline.json so restarting the script
# does not erase what "normal" looked like. --update-baseline accepts
# the current state as the new normal. STOP.txt in the outdir stops it.
#
#   python pc_watch.py --once
#   python pc_watch.py --interval 60
#   python pc_watch.py --gui   (optional dashboard, terminal is default)
#
# Windows, Linux, macOS. psutil helps a lot but is not required.
import argparse
import csv
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

__version__ = "1.4.2"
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
    # CSV is the main log. JSONL twin because it is easier to grep
    # and parse later, TXT only if CSV writing itself fails.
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


_last_alert = None


def alert(outdir, level, msg):
    # Same alert back to back is one alert, not fifty. A stuck
    # condition (canary tripped, Defender off) used to fill the log
    # every interval; now it logs once until something else happens.
    global _last_alert
    if (level, msg) == _last_alert:
        return
    _last_alert = (level, msg)
    # Full message to CSV; truncation is display-only.
    log_csv(Path(outdir) / "alerts.csv", {"level": level, "msg": msg})
    print("[%s] %s" % (level, msg[:200]))


def result(status, data=None, error=None):
    # One shape for every collector. Keeping error separate matters:
    # "sensor failed" must never look like "nothing changed".
    return {"status": status, "data": data, "error": error}


# Collectors. Each one returns status/data/error so a broken
# sensor shows up as an error, not as a fake reading.

def collect_processes():
    # Keep every instance, and keep names whole - "Docker Desktop.exe"
    # is one process, not two, and 20 firefox windows is not 1.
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
    # Full list, no trimming here. Truncating before comparing
    # would hide a new port that lands past the cut-off.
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
    # Try each temp source on its own. One failing (say psutil has
    # no sensors) should not stop nvidia-smi from being tried.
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
    # AMD next. amd-smi is the newer tool, rocm-smi the older one,
    # hwmon covers Linux boxes with neither installed.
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
    # Sorted so the hash only changes when entries actually change,
    # not when the OS lists them in a different order.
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


def _run(cmd, timeout=15):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def collect_disk():
    bits, errors = [], []
    mounts = []
    if HAS_PSUTIL:
        try:
            mounts = [p.mountpoint for p in psutil.disk_partitions(all=False)]
        except Exception as e:
            errors.append("psutil: %s" % e)
    if not mounts:
        mounts = [str(Path.home().anchor or "/"), str(Path.home())]
    for m in sorted(set(mounts)):
        try:
            u = shutil.disk_usage(m)
            bits.append("%s=%.1f%%used,free=%.1fGB" % (
                m, 100.0 * u.used / u.total if u.total else 0,
                u.free / 1e9))
        except OSError as e:
            errors.append("%s: %s" % (m, e))
    if bits:
        return result("OK" if not errors else "PARTIAL", bits,
                      "; ".join(errors) or None)
    return result("ERROR", None, "; ".join(errors) or "no disk readable")


def collect_ram_cpu():
    bits, errors = [], []
    if HAS_PSUTIL:
        try:
            bits.append("cpu=%.1f%%" % psutil.cpu_percent(interval=0.2))
            vm = psutil.virtual_memory()
            bits.append("ram=%.1f%%,free=%.1fGB" % (vm.percent, vm.available / 1e9))
            return result("OK", bits)
        except Exception as e:
            errors.append("psutil: %s" % e)
    try:
        load = os.getloadavg()
        bits.append("load1=%.2f" % load[0])
    except (OSError, AttributeError):
        pass
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        try:
            vals = {}
            for line in meminfo.read_text(errors="ignore").splitlines():
                k, _, v = line.partition(":")
                vals[k.strip()] = v.strip()
            total = int(vals["MemTotal"].split()[0])
            avail = int(vals.get("MemAvailable", "0").split()[0])
            if total:
                bits.append("ram=%.1f%%,free=%.1fGB" % (
                    100.0 * (total - avail) / total, avail * 1024 / 1e9))
        except Exception as e:
            errors.append("meminfo: %s" % e)
    if platform.system() == "Darwin" and shutil.which("vm_stat"):
        try:
            r = _run(["vm_stat"], 10)
            if r.returncode == 0:
                bits.append("vm_stat=ok")
        except Exception as e:
            errors.append("vm_stat: %s" % e)
    if bits:
        return result("OK" if not errors else "PARTIAL", bits,
                      "; ".join(errors) or None)
    return result("UNAVAILABLE", None, "; ".join(errors) or "no cpu/ram source")


def collect_battery():
    if HAS_PSUTIL:
        try:
            b = psutil.sensors_battery()
            if b is not None:
                return result("OK", ["battery=%.0f%%,ac=%s" % (
                    b.percent, bool(b.power_plugged))])
        except Exception:
            pass
    base = Path("/sys/class/power_supply")
    if base.is_dir():
        bits = []
        try:
            for dev in sorted(base.iterdir()):
                cap, status = dev / "capacity", dev / "status"
                online = dev / "online"
                if cap.is_file():
                    bits.append("%s=%s%%,%s" % (
                        dev.name, cap.read_text(errors="ignore").strip(),
                        status.read_text(errors="ignore").strip()
                        if status.is_file() else "?"))
                elif online.is_file():
                    bits.append("%s_online=%s" % (
                        dev.name, online.read_text(errors="ignore").strip()))
        except OSError as e:
            return result("ERROR", None, str(e))
        if bits:
            return result("OK", bits)
        return result("UNAVAILABLE", None, "no battery (desktop/VM)")
    if platform.system() == "Darwin" and shutil.which("pmset"):
        try:
            r = _run(["pmset", "-g", "batt"], 10)
            if r.returncode == 0 and r.stdout.strip():
                return result("OK", [r.stdout.strip().replace("\n", "|")[:200]])
        except Exception as e:
            return result("ERROR", None, str(e))
    return result("UNAVAILABLE", None, "no battery source")


def _gateway():
    route = Path("/proc/net/route")
    if route.is_file():
        try:
            for line in route.read_text(errors="ignore").splitlines()[1:]:
                f = line.split()
                if len(f) >= 3 and f[1] == "00000000" and f[2] != "00000000":
                    return ".".join(str(int(f[2][i:i+2], 16))
                                    for i in (6, 4, 2, 0))
        except Exception:
            pass
    return None


def _ping(host):
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", "1000", host]
    elif platform.system() == "Darwin":
        cmd = ["ping", "-c", "1", "-W", "1000", host]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", host]
    r = _run(cmd, 5)
    m = re.search(r"time[=<]\s*([\d.]+)\s*ms", r.stdout or "")
    return float(m.group(1)) if m else None


def collect_latency():
    # One ping each, short timeout. This runs in a loop, so it
    # must never hang the snapshot waiting on a dead network.
    bits, errors = [], []
    if not shutil.which("ping"):
        return result("UNAVAILABLE", None, "ping not found")
    for label, host in (("gateway", _gateway()), ("1.1.1.1", "1.1.1.1")):
        if not host:
            continue
        try:
            ms = _ping(host)
            if ms is None:
                errors.append("%s: no reply" % label)
            else:
                bits.append("%s=%.1fms" % (label, ms))
        except Exception as e:
            errors.append("%s: %s" % (label, e))
    if bits:
        return result("OK" if not errors else "PARTIAL", bits,
                      "; ".join(errors) or None)
    return result("ERROR", None, "; ".join(errors) or "ping failed")


def collect_drift():
    # Names only, never the volatile stuff. schtasks prints next run
    # time and status, sc prints state and PID - hash those raw lines
    # and the hash changes every run, which is how you get a
    # "tasks/services changed" alert every minute forever. A task or
    # service appearing, vanishing, or changing start type is the
    # change worth waking up for, so that is all that goes in.
    bits, errors = [], []
    if os.name == "nt":
        try:
            r = _run(["schtasks", "/query", "/fo", "CSV", "/nh"], 30)
            if r.returncode == 0:
                for row in csv.reader(r.stdout.splitlines()):
                    if row and row[0].strip():
                        bits.append("task:" + row[0].strip())
            else:
                errors.append("schtasks: %s" % r.stderr.strip()[:120])
        except Exception as e:
            errors.append("schtasks: %s" % e)
        # StartMode (Auto/Manual/Disabled) is stable; running state
        # and PID are not, so they stay out.
        try:
            r = _run(["powershell", "-NoProfile", "-Command",
                      "Get-CimInstance Win32_Service | "
                      "ForEach-Object { $_.Name + '=' + $_.StartMode }"], 30)
            names = [l.strip() for l in r.stdout.splitlines() if "=" in l]
            if r.returncode == 0 and names:
                bits += ["service:" + n for n in names]
            else:
                raise RuntimeError(r.stderr.strip()[:120] or "no output")
        except Exception:
            # Older boxes without CIM: names alone still beat noise.
            try:
                r = _run(["sc", "query", "state=", "all"], 30)
                if r.returncode == 0:
                    for l in r.stdout.splitlines():
                        if l.strip().upper().startswith("SERVICE_NAME:"):
                            bits.append("service:" +
                                        l.split(":", 1)[1].strip())
                else:
                    errors.append("services: %s" % r.stderr.strip()[:120])
            except Exception as e:
                errors.append("services: %s" % e)
    elif platform.system() == "Darwin":
        if shutil.which("launchctl"):
            try:
                r = _run(["launchctl", "list"], 15)
                if r.returncode == 0:
                    # Columns are PID, last exit status, label. The
                    # first two change constantly; the label is the job.
                    for l in r.stdout.splitlines()[1:]:
                        parts = l.split(None, 2)
                        if len(parts) == 3:
                            bits.append("launchd:" + parts[2].strip())
            except Exception as e:
                errors.append("launchctl: %s" % e)
    else:
        if shutil.which("systemctl"):
            try:
                r = _run(["systemctl", "list-unit-files", "--state=enabled",
                          "--no-legend", "--no-pager"], 20)
                if r.returncode == 0:
                    for l in r.stdout.splitlines():
                        parts = l.split()
                        if parts:
                            # unit + enabled state, nothing volatile
                            bits.append("systemd:" + parts[0] + "=" +
                                        (parts[1] if len(parts) > 1
                                         else "enabled"))
                else:
                    errors.append("systemctl: %s" % r.stderr.strip()[:120])
            except Exception as e:
                errors.append("systemctl: %s" % e)
        if shutil.which("crontab"):
            try:
                r = _run(["crontab", "-l"], 10)
                if r.returncode == 0:
                    bits += ["cron:" + " ".join(l.split())
                             for l in r.stdout.splitlines()
                             if l.strip() and not l.strip().startswith("#")]
            except Exception as e:
                errors.append("crontab: %s" % e)
        for p in (Path("/etc/crontab"),):
            try:
                if p.is_file():
                    bits += ["etc-cron:" + " ".join(l.split())
                             for l in p.read_text(errors="ignore").splitlines()
                             if l.strip() and not l.strip().startswith("#")]
            except OSError as e:
                errors.append("crontab file: %s" % e)
    if bits:
        return result("OK" if not errors else "PARTIAL", sorted(set(bits)),
                      "; ".join(errors) or None)
    return result("UNAVAILABLE", None,
                  "; ".join(errors) or "no tasks/services source")

def collect_failed_logins():
    # Best effort only - these logs usually need admin/root.
    # Unreadable is reported as unavailable, not as zero.
    if os.name == "nt":
        try:
            r = _run(["wevtutil", "qe", "Security",
                      "/q:*[System[(EventID=4625)]]",
                      "/c:100", "/f:text"], 30)
            if r.returncode == 0:
                return result("OK", [str(r.stdout.count("Event ID:"))])
            return result("UNAVAILABLE", None,
                          (r.stderr.strip() or "Security log unreadable")[:160])
        except Exception as e:
            return result("ERROR", None, str(e))
    for p in (Path("/var/log/auth.log"), Path("/var/log/secure")):
        try:
            if p.is_file():
                text = p.read_text(errors="ignore")
                return result("OK", [str(text.count("Failed password")
                                          + text.count("authentication failure"))])
        except OSError as e:
            return result("UNAVAILABLE", None, "%s: %s" % (p, e))
    if shutil.which("lastb"):
        try:
            r = _run(["lastb", "-n", "100"], 10)
            if r.returncode == 0:
                lines = [l for l in r.stdout.splitlines()
                         if l.strip() and not l.startswith("btmp")]
                return result("OK", [str(len(lines))])
        except Exception as e:
            return result("ERROR", None, str(e))
    return result("UNAVAILABLE", None, "failed-login log not readable")


def collect_gpu():
    bits, errors = [], []
    if shutil.which("nvidia-smi"):
        try:
            r = _run(["nvidia-smi",
                      "--query-gpu=utilization.gpu,memory.used,memory.total",
                      "--format=csv,noheader,nounits"], 15)
            if r.returncode == 0 and r.stdout.strip():
                for line in r.stdout.strip().splitlines():
                    f = [x.strip() for x in line.split(",")]
                    if len(f) >= 3:
                        bits.append("nvidia=util%s%%,vram%s/%sMiB" % tuple(f[:3]))
            else:
                errors.append("nvidia-smi: %s" % (r.stderr.strip() or "no output"))
        except Exception as e:
            errors.append("nvidia-smi: %s" % e)
    for tool, args in (("amd-smi", ["metric", "--usage", "--mem-usage", "--csv"]),
                       ("rocm-smi", ["--showuse", "--showmeminfo", "vram",
                                     "--csv"])):
        if shutil.which(tool):
            try:
                r = _run([tool] + args, 20)
                if r.returncode == 0 and r.stdout.strip():
                    bits.append("amd=%s" % r.stdout.strip().replace("\n", "|")[:240])
                else:
                    errors.append("%s: %s" % (tool, r.stderr.strip() or "no output"))
            except Exception as e:
                errors.append("%s: %s" % (tool, e))
            break
    if bits:
        return result("OK" if not errors else "PARTIAL", bits,
                      "; ".join(errors) or None)
    return result("UNAVAILABLE", None,
                  "; ".join(errors) or "no GPU tool (nvidia/amd-smi)")


# Canaries. Check the hashes first, plant second - otherwise a
# restart would replace a deleted canary before anyone noticed.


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
    # Existence is not enough - an encrypted canary still exists.
    # Compare the hash.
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
    # First run: plant and record hashes. Later runs: verify only,
    # unless reset was asked for on purpose.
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


# Baseline on disk, so a restart does not reset normal.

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
    # Only sensors that actually worked go in. A dead sensor
    # leaving a key out is how diffing knows to skip it.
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
    if snap.get("drift", {}).get("status") in ("OK", "PARTIAL") \
            and snap["drift"]["data"] is not None:
        obs["drift_hash"] = short_hash("|||".join(snap["drift"]["data"]))
    return obs


def diff_observations(old, new):
    # Missing key on either side = that sensor was down, skip it
    # instead of reporting a change that never happened.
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
    if "drift_hash" in old and "drift_hash" in new \
            and old["drift_hash"] != new["drift_hash"]:
        changes.append("scheduled tasks/services changed")
    return changes


# One snapshot = run every collector, write one row.

def snapshot(outdir, canary_dir):
    # Run everything once, build the log row, keep errors in
    # their own column where they belong.
    snap = {
        "processes": collect_processes(),
        "listeners": collect_listeners(),
        "net": collect_net(),
        "defender": collect_defender(),
        "autoruns": collect_autoruns(),
        "hosts": collect_hosts(),
        "usb": collect_usb(),
        "thermals": collect_temps(),
        "disk": collect_disk(),
        "ram_cpu": collect_ram_cpu(),
        "battery": collect_battery(),
        "latency": collect_latency(),
        "drift": collect_drift(),
        "failed_logins": collect_failed_logins(),
        "gpu": collect_gpu(),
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
        "disk": "|".join(snap["disk"]["data"] or []),
        "ram_cpu": ",".join(snap["ram_cpu"]["data"] or []),
        "battery": "|".join(snap["battery"]["data"] or []),
        "latency_ms": ",".join(snap["latency"]["data"] or []),
        "drift_hash": short_hash("|||".join(snap["drift"]["data"]))
                      if snap["drift"]["data"] is not None else "",
        "failed_logins": ",".join(snap["failed_logins"]["data"] or []),
        "gpu": "|".join(snap["gpu"]["data"] or []),
        "errors": "; ".join(errors),
    }
    log_csv(Path(outdir) / "snapshot.csv", row)
    return snap, row



# --- optional GUI -------------------------------------------------------
# Terminal is the default and stays that way. --gui is just a window
# for people who would rather click Start than type, and to grab the
# log files without hunting for them. tkinter ships with Python on
# Windows and macOS; on Linux it is usually python3-tk.
def _open_path(path):
    # Each OS has its own "open this" - no shell, just the handler.
    if os.name == "nt":
        os.startfile(str(path))  # noqa: S606 - Windows only
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])


def _count_lines(path):
    try:
        with open(path, "rb") as f:
            return sum(1 for _ in f)
    except OSError:
        return 0


def _fmt_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return "%.1f %s" % (n, unit) if unit != "B" else "%d B" % n
        n /= 1024.0


def run_gui(args):
    try:
        import threading
        import tkinter as tk
        from tkinter import messagebox, ttk
    except ImportError:
        print("tkinter is not installed, so no GUI. On Debian/Ubuntu: "
              "sudo apt install python3-tk  (Arch: sudo pacman -S tk)")
        print("Terminal mode still works: python pc_watch.py --once")
        return 1

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    stop_flag = threading.Event()
    state = {"running": False, "started": None, "last": None, "row": {}}

    try:
        root = tk.Tk()
    except tk.TclError as e:
        print("No display available for the GUI (%s)." % e)
        print("Terminal mode still works: python pc_watch.py --once")
        return 1
    root.title("pc_watch %s" % __version__)
    root.geometry("640x560")

    stats = tk.StringVar(value="not started yet")
    tk.Label(root, textvariable=stats, justify="left",
             font=("TkFixedFont", 10)).pack(anchor="w", padx=10, pady=8)

    body = tk.Text(root, height=18, wrap="word")
    body.pack(fill="both", expand=True, padx=10)

    def refresh_stats():
        # How much we have actually collected, not just that we ran.
        snaps = max(0, _count_lines(outdir / "snapshot.csv") - 1)
        alerts = max(0, _count_lines(outdir / "alerts.csv") - 1)
        sizes = []
        for name in ("snapshot.csv", "snapshot.jsonl", "snapshot.txt",
                     "alerts.csv", "alerts.jsonl"):
            f = outdir / name
            if f.exists():
                sizes.append("%s %s" % (name, _fmt_size(f.stat().st_size)))
        up = "-"
        if state["started"]:
            secs = int(time.time() - state["started"])
            up = "%dh %02dm %02ds" % (secs // 3600, secs // 60 % 60, secs % 60)
        stats.set("running: %s   uptime: %s   last collection: %s\n"
                  "snapshots: %d   alerts: %d\nlogs: %s"
                  % ("yes" if state["running"] else "no", up,
                     state["last"] or "-", snaps, alerts,
                     ", ".join(sizes) or "none yet"))
        root.after(1000, refresh_stats)

    def show_row(row):
        body.delete("1.0", "end")
        for k, v in row.items():
            body.insert("end", "%s: %s\n" % (k, v))

    def worker():
        # Same checks as terminal mode, just driven by the buttons.
        tripped = plant_canaries(args.canary_dir, outdir,
                                 reset=args.reset_canaries)
        if tripped:
            alert(outdir, "CRITICAL", "CANARY TRIPPED: " + ",".join(tripped))
        previous = None
        while not stop_flag.is_set():
            try:
                snap, row = snapshot(outdir, args.canary_dir)
                obs = observation(snap)
                if previous:
                    for change in diff_observations(previous, obs):
                        alert(outdir, "ALERT", change)
                merged = dict(previous or {})
                merged.update(obs)
                previous = merged
                state["row"] = row
                state["last"] = datetime.now().strftime("%H:%M:%S")
                root.after(0, show_row, row)
            except Exception as ex:
                alert(outdir, "ERR", str(ex))
            stop_flag.wait(max(5, args.interval))
        state["running"] = False

    def start():
        if state["running"]:
            return
        stop_flag.clear()
        state["running"] = True
        state["started"] = time.time()
        threading.Thread(target=worker, daemon=True).start()

    def stop():
        stop_flag.set()
        state["running"] = False

    def grab(name):
        f = outdir / name
        if not f.exists():
            messagebox.showinfo("pc_watch", "%s does not exist yet - "
                                "press Start first." % name)
            return
        _open_path(f)

    bar = tk.Frame(root)
    bar.pack(pady=8)
    for label, fn in (("Start", start), ("Stop", stop),
                      ("Snapshot CSV", lambda: grab("snapshot.csv")),
                      ("Snapshot JSONL", lambda: grab("snapshot.jsonl")),
                      ("Alerts CSV", lambda: grab("alerts.csv")),
                      ("Log folder", lambda: _open_path(outdir))):
        ttk.Button(bar, text=label, command=fn).pack(side="left", padx=3)

    refresh_stats()
    root.mainloop()
    stop_flag.set()
    return 0


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Cross-platform system sentinel")
    p.add_argument("--interval", type=int, default=60,
                   help="Seconds between snapshots")
    # Home, not cwd: scheduled tasks start in System32 on Windows and
    # can't write there. Logs belong with the user anyway.
    p.add_argument("--outdir", default=str(Path.home() / "watch-logs"),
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
    p.add_argument("--gui", action="store_true",
                   help="Open the optional dashboard (terminal is default)")
    p.add_argument("--version", action="version",
                   version="pc_watch %s" % __version__)
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if args.gui:
        return run_gui(args)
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

    print("snapshots saved to: %s" % outdir.resolve())
    print("  snapshot.csv / snapshot.jsonl / alerts.csv in that folder")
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
