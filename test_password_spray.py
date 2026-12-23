from password_spray import detect_password_spray, load_logs


def make(ip, users, per_user=2, success=None):
    rows = [{"timestamp": "2026-12-23T08:00:00Z", "username": u,
             "src_ip": ip, "result": "failed"}
            for u in users for _ in range(per_user)]
    if success:
        rows.append({"timestamp": "2026-12-23T08:30:00Z", "username": success,
                     "src_ip": ip, "result": "success"})
    return rows


def test_spray_flagged():
    findings = detect_password_spray(make("198.51.100.23", [f"user{i}" for i in range(10)]))
    assert len(findings) == 1
    assert findings[0]["users_targeted"] == 10
    assert findings[0]["severity"] == "High"


def test_success_after_spray_is_critical():
    rows = make("198.51.100.23", [f"user{i}" for i in range(9)], success="user3")
    findings = detect_password_spray(rows)
    assert findings[0]["severity"] == "Critical"
    assert findings[0]["success_after_spray"] == ["user3"]


def test_single_account_brute_force_not_spray():
    # 20 failures against one user is brute force, not spraying.
    assert detect_password_spray(make("198.51.100.23", ["alex"], per_user=20)) == []


def test_sample_file():
    findings = detect_password_spray(load_logs("sample_password_spray_logs.csv"))
    assert len(findings) == 1
    assert findings[0]["success_after_spray"] == ["priya"]
