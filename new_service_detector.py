"""New Windows service detector (event 7045 style CSV, offline).

Installing a service is a classic persistence move (MITRE ATT&CK
T1543.003). This scores service-install rows: HIGH when the image path is
user-writable (Temp/AppData/Users/Public) or launches a LOLBin
(rundll32/regsvr32/mshta) or encoded PowerShell, MEDIUM for other new
services, LOW for vendor paths under Program Files / System32. A new
service is not automatically malicious — check the change record first.
"""
import csv, sys

USER_WRITABLE = ("\\temp\\", "\\appdata\\", "\\users\\", "\\public\\", "\\programdata\\")
LOLBINS = ("rundll32", "regsvr32", "mshta", "wscript", "cscript")
VENDOR_PATHS = ("c:\\program files", "c:\\windows\\system32")

def score_row(row):
    image = (row.get("image_path") or "").lower(); reasons = []
    if any(p in image for p in USER_WRITABLE):
        reasons.append("user-writable-path")
    if any(b in image for b in LOLBINS):
        reasons.append("lolbin-launcher")
    if "powershell" in image and ("-enc" in image or "-e " in image):
        reasons.append("encoded-powershell")
    if reasons:
        severity = "HIGH"
    elif image.startswith(VENDOR_PATHS):
        severity = "LOW"; reasons.append("vendor-path")
    else:
        severity = "MEDIUM"; reasons.append("new-service-review")
    return dict(row, severity=severity, reasons=reasons)

def analyse(rows):
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    return sorted((score_row(r) for r in rows), key=lambda f: order[f["severity"]])

SAMPLE = [
    {"host": "WS-14", "user": "alice", "service": "UpdSvc",
     "image_path": "C:\\Users\\alice\\AppData\\Local\\Temp\\upd.exe"},
    {"host": "WS-14", "user": "SYSTEM", "service": "VendorAgent",
     "image_path": "C:\\Program Files\\Vendor\\agent.exe"},
]

if __name__ == "__main__":
    rows = list(csv.DictReader(open(sys.argv[1]))) if len(sys.argv) > 1 else SAMPLE
    for f in analyse(rows):
        print(f"{f['severity']:6} {','.join(f['reasons'])} (MITRE T1543.003): "
              f"{f['host']},{f['user']},{f['service']},{f['image_path']}")
