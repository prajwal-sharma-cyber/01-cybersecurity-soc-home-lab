# Scheduled-task persistence playbook (T1053.005)

`scheduled_task_detector.py` flags scheduled-task creation (`schtasks
/create`, Windows event 4698) whose action looks like persistence: running
from Temp/AppData/ProgramData, encoded or hidden PowerShell, script hosts
(wscript/mshta/rundll32), or a download cradle (CRITICAL). A clean task is
still listed as LOW "review" so new tasks are never invisible.

## How to access / run
```bash
git clone https://github.com/prajwal-sharma-cyber/01-cybersecurity-soc-home-lab.git
cd 01-cybersecurity-soc-home-lab
python3 scheduled_task_detector.py sample_scheduled_tasks.csv
python3 -m pytest test_scheduled_task_detector.py -q
```
Sample output:
`HIGH user-writable-path (MITRE T1053.005): WS-14,alice,"schtasks /create /tn UpdateCheck ..."`

Triage: who created it and when, what does the action run and from where,
is there a matching change ticket, and what else did that account do in
the same window? Preserve the task XML before disabling it.
