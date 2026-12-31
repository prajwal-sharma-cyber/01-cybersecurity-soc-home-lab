from scheduled_task_detector import scan_line, scan_lines

def test_temp_path_task_high():
    hits = scan_line(r"schtasks /create /tn X /tr C:\Users\a\AppData\Local\Temp\x.exe")
    assert hits and hits[0]["severity"] == "HIGH" and hits[0]["mitre"] == "T1053.005"

def test_encoded_powershell_flagged():
    hits = scan_line("Event ID 4698 powershell -w hidden -enc aQBmAA==")
    assert {h["pattern"] for h in hits} >= {"encoded-powershell", "hidden-window"}

def test_legit_task_is_low_review_only():
    hits = scan_line(r"schtasks /create /tn Backup /tr C:\Program Files\Backup\backup.exe")
    assert hits[0]["severity"] == "LOW"

def test_non_task_lines_ignored():
    assert scan_lines(["powershell -enc aQBmAA==", "user logged on"]) == []
