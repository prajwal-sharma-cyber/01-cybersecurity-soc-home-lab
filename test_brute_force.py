from brute_force import detect_brute_force

def rows(user, results, src="198.51.100.7"):
    return [{"timestamp": f"2026-12-26T10:{i:02d}:00", "user": user,
             "src": src, "result": r} for i, r in enumerate(results)]

def test_burst_of_failures_flagged_high():
    f = detect_brute_force(rows("alice", ["failure"] * 12))
    assert len(f) == 1 and f[0]["severity"] == "HIGH"

def test_success_after_burst_is_critical():
    f = detect_brute_force(rows("alice", ["failure"] * 12 + ["success"]))
    assert f[0]["severity"] == "CRITICAL" and f[0]["success_after_burst"]

def test_few_failures_not_flagged():
    assert detect_brute_force(rows("bob", ["failure"] * 3 + ["success"])) == []

def test_spread_out_failures_not_flagged():
    spread = [{"timestamp": f"2026-12-26T{h:02d}:00:00", "user": "carol",
               "src": "198.51.100.7", "result": "failure"} for h in range(12)]
    assert detect_brute_force(spread) == []

def test_other_users_unaffected():
    data = rows("alice", ["failure"] * 12) + rows("bob", ["success"])
    assert [f["user"] for f in detect_brute_force(data)] == ["alice"]
