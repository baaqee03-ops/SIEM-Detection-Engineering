
import csv
from collections import defaultdict, Counter
from datetime import datetime

def time_bucket(timestamp):
    value = datetime.fromisoformat(
        timestamp.replace("Z", "+00:00")
    )

    return value.replace(
        minute=(value.minute // 15) * 15,
        second=0,
        microsecond=0
    )

def analyze_events(events, threshold=5):
    failures = Counter()
    user_groups = defaultdict(set)

    for event in events:
        if str(event["event_id"]) != "4625":
            continue

        user = event["username"].strip().lower()
        ip = event["source_ip"].strip()

        if not user or ip in ("", "-"):
            continue

        bucket = time_bucket(event["timestamp"])

        failures[(bucket, user, ip)] += 1

        if event["substatus"].lower() == "0xc000006a":
            user_groups[(bucket, ip)].add(user)

    brute_force = [
        {
            "user": user,
            "source_ip": ip,
            "failed_attempts": count,
            "window": bucket.isoformat()
        }
        for (bucket, user, ip), count in failures.items()
        if count >= threshold
    ]

    password_spraying = [
        {
            "source_ip": ip,
            "targeted_users": len(users),
            "window": bucket.isoformat()
        }
        for (bucket, ip), users in user_groups.items()
        if len(users) >= threshold
    ]

    return {
        "repeated_logins": brute_force,
        "password_spraying": password_spraying
    }

if __name__ == "__main__":
    with open("sample_security_logs.csv", newline="") as file:
        events = list(csv.DictReader(file))

    results = analyze_events(events)

    print("--- SIEM Detection Report ---")

    for category, findings in results.items():
        print(f"\n{category.upper()}")

        for finding in findings:
            print(finding)

        print(f"Total findings: {len(findings)}")
