
import unittest
import csv
from detection_validator import analyze_events

class TestDetectionEngineering(unittest.TestCase):

    def setUp(self):
        with open("sample_security_logs.csv", newline="") as file:
            self.events = list(csv.DictReader(file))

    def test_repeated_failed_logins(self):
        results = analyze_events(self.events)

        self.assertEqual(
            len(results["repeated_logins"]), 1
        )

        self.assertEqual(
            results["repeated_logins"][0]["failed_attempts"],
            5
        )

    def test_password_spraying(self):
        results = analyze_events(self.events)

        self.assertEqual(
            len(results["password_spraying"]), 1
        )

        self.assertEqual(
            results["password_spraying"][0]["targeted_users"],
            5
        )

    def test_successful_logons_ignored(self):
        events = [
            event for event in self.events
            if event["event_id"] == "4624"
        ]

        results = analyze_events(events)

        self.assertEqual(results["repeated_logins"], [])
        self.assertEqual(results["password_spraying"], [])

    def test_higher_threshold(self):
        results = analyze_events(self.events, threshold=6)

        self.assertEqual(results["repeated_logins"], [])
        self.assertEqual(results["password_spraying"], [])

if __name__ == "__main__":
    unittest.main()
