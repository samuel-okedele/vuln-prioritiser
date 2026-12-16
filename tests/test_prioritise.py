"""Tests for the scoring rules in prioritise.py.

Run them from the project folder with:
    python3 -m unittest

Each test builds a made-up finding, scores it, and checks the answer is what
we expect. If someone changes the scoring by mistake, a test fails and says so.
These tests never download anything.
"""

import unittest

import prioritise


def make_finding(**changes):
    """Return a basic, low-risk finding. Pass keyword arguments to change any column."""
    finding = {
        "On KEV": False,
        "Ransomware Use": "",
        "EPSS": 0.0,
        "CVSS3.1 Base": 0.0,
        "Asset Criticality": 1,
        "Environment": "Production",
    }
    finding.update(changes)  # e.g. make_finding(**{"On KEV": True}) switches KEV on
    return finding


class TestRiskScore(unittest.TestCase):

    def test_worst_case_scores_100(self):
        f = make_finding(**{"On KEV": True, "Ransomware Use": "Known", "EPSS": 1.0,
                            "CVSS3.1 Base": 10.0, "Asset Criticality": 5})
        self.assertEqual(prioritise.risk_score(f), 100)

    def test_kev_adds_its_points(self):
        without = prioritise.risk_score(make_finding())
        with_kev = prioritise.risk_score(make_finding(**{"On KEV": True}))
        self.assertEqual(with_kev - without, prioritise.POINTS_KEV)

    def test_exploited_beats_higher_cvss(self):
        # The lesson of the whole project: an exploited 7.8 outranks an unexploited 9.8.
        exploited = make_finding(**{"On KEV": True, "CVSS3.1 Base": 7.8})
        unexploited = make_finding(**{"CVSS3.1 Base": 9.8})
        self.assertGreater(prioritise.risk_score(exploited), prioritise.risk_score(unexploited))

    def test_test_server_scores_lower_than_production(self):
        prod = make_finding(**{"On KEV": True, "Environment": "Production"})
        test = make_finding(**{"On KEV": True, "Environment": "Test"})
        self.assertLess(prioritise.risk_score(test), prioritise.risk_score(prod))


class TestPriority(unittest.TestCase):

    def test_bands(self):
        self.assertEqual(prioritise.priority(100), ("P1", 3))
        self.assertEqual(prioritise.priority(70), ("P1", 3))   # exactly on the line counts
        self.assertEqual(prioritise.priority(69), ("P2", 14))
        self.assertEqual(prioritise.priority(30), ("P3", 30))
        self.assertEqual(prioritise.priority(0), ("P4", 90))


if __name__ == "__main__":
    unittest.main()
