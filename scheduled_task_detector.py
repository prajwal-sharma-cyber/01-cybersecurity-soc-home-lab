"""Scheduled-task creation detector (defensive, offline).

Attackers plant persistence with scheduled tasks (MITRE T1053.005): a task
that runs a script from a temp/appdata folder, an encoded PowerShell blob,
or a binary in a user-writable path, often created via schtasks.exe or
Windows Security event 4698. This flags those patterns in exported log
lines (CSV with host,user,command columns, or plain text lines).
It only reads logs; it never creates or runs a task.
"""
import csv, re, sys

SUSPICIOUS = [
    ("user-writable-path", re.compile(r"(\\temp\\|\\appdata\\|\\programdata\\|/tmp/)", re.I), "HIGH"),
    ("encoded-powershell", re.compile(r"powershell(\.exe)?\s+.*(-enc|-encodedcommand)\b", re.I), "HIGH"),
    ("hidden-window", re.compile(r"powershell(\.exe)?\s+.*(-w\s+hidden|-windowstyle\s+hidden)", re.I), "MEDIUM"),
    ("script-host", re.compile(r"\b(wscript|cscript|mshta|rundll32)(\.exe)?\b", re.I), "MEDIUM"),
    ("download-cradle", re.compile(r"(invoke-expression|iex\s*\(|downloadstring|certutil.*-urlcache)", re.I), "CRITICAL"),
]
CREATE_HINT = re.compile(r"(schtasks(\.exe)?\s+/create|event\s*id[:= ]*4698|\\b4698\\b|at\.exe\s+\\\\)", re.I)

def scan_line(line):
    if not CREATE_HINT.search(line):
        return []
    hits = [{"pattern": name, "severity": sev, "mitre": "T1053.005", "line": line.strip()}
            for name, rx, sev in SUSPICIOUS if rx.search(line)]
    if not hits:
        hits = [{"pattern": "task-created-review", "severity": "LOW",
                 "mitre": "T1053.005", "line": line.strip()}]
    return hits

def scan_lines(lines):
    return [hit for line in lines for hit in scan_line(line)]

def main(path):
    with open(path, newline="") as fh:
        text = fh.read()
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("host,")]
    hits = scan_lines(lines)
    if not hits:
        print("No scheduled-task creation found.")
    for h in hits:
        print(f"{h['severity']} {h['pattern']} (MITRE {h['mitre']}): {h['line'][:110]}")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "sample_scheduled_tasks.csv")
