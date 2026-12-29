from new_admin_alert import analyse
def row(ts="2026-12-29 10:00", group="Domain Admins", change="added"):
    return {"timestamp": ts, "actor": "admin.jdoe", "target_user": "svc_backup",
            "group": group, "change": change}
def test_business_hours_medium():
    a = analyse([row()]); assert len(a) == 1 and a[0]["level"] == "MEDIUM"
def test_off_hours_high():
    assert analyse([row(ts="2026-12-29 02:30")])[0]["level"] == "HIGH"
def test_removal_and_normal_group_quiet():
    assert analyse([row(change="removed"), row(group="Helpdesk")]) == []
def test_case_insensitive_group():
    assert len(analyse([row(group="administrators")])) == 1
