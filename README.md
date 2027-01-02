

## New-service persistence detector

`new_service_detector.py` scores service-install rows (event 7045 style):
user-writable image paths, LOLBin launchers and encoded PowerShell are
HIGH (ATT&CK T1543.003); vendor paths are LOW review items. Playbook:
[`docs/new-service-playbook.md`](docs/new-service-playbook.md).

```bash
python new_service_detector.py sample_services.csv
python -m pytest test_new_service_detector.py
```

Sample output: `HIGH   user-writable-path (MITRE T1543.003): WS-14,alice,UpdSvc,...`
