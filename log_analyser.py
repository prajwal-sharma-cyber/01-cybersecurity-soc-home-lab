import csv
from collections import Counter

LOG_FILE = "../data/sample_authentication_logs.csv"
FAILURE_THRESHOLD = 3

events = []

with open(LOG_FILE, newline="", encoding="utf-8") as file:
    reader = csv.DictReader(file)
    events = list(reader)

failed_by_ip = Counter(
    event["source_ip"]
    for event in events
    if event["event_type"] == "LOGIN_FAILED"
)

print("=== SOC LOG ANALYSIS ===\n")

print("Failed login attempts by IP:")
for ip, count in failed_by_ip.items():
    print(f"  {ip}: {count}")

print("\nPotentially suspicious IP addresses:")
for ip, count in failed_by_ip.items():
    if count >= FAILURE_THRESHOLD:
        print(f"  ALERT: {ip} generated {count} failed login attempts")

print("\nSuccessful logins following suspicious activity:")
for event in events:
    if event["event_type"] == "LOGIN_SUCCESS":
        previous_failures = failed_by_ip[event["source_ip"]]
        if previous_failures >= FAILURE_THRESHOLD:
            print(
                f"  REVIEW: {event['username']} logged in successfully "
                f"from {event['source_ip']} at {event['timestamp']}"
            )

print("\nAnalysis complete.")
