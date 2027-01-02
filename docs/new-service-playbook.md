# New service playbook (T1543.003)

A new Windows service (event 7045) is persistence until proven otherwise.

1. Check the change record / software deployment schedule for the host.
2. Verify the image path: user-writable folders (Temp, AppData, Public,
   ProgramData) or LOLBin launchers (rundll32, regsvr32, mshta) are HIGH.
3. Check the binary's signer and hash reputation; unsigned + new = isolate.
4. Pivot: who installed it, what ran just before, any matching scheduled
   task or Run key on the same host?
5. If malicious: stop/disable the service, preserve the binary and logs,
   then hunt the service name and image path across the fleet.

How to access / run:

```bash
git clone https://github.com/prajwal-sharma-cyber/01-cybersecurity-soc-home-lab.git
cd 01-cybersecurity-soc-home-lab
python new_service_detector.py sample_services.csv
python -m pytest test_new_service_detector.py
```

Sample output:
`HIGH   user-writable-path (MITRE T1543.003): WS-14,alice,UpdSvc,C:\Users\alice\AppData\Local\Temp\upd.exe`
