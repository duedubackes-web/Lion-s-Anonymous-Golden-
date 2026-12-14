import unittest

from correlation.entity_graph import build_entity_graph, find_anchors
from correlation.timeline import normalize_timestamp, normalize_timeline


class TimelineTests(unittest.TestCase):
    def test_normalizes_legacy_events_to_utc_and_sorts(self):
        result = normalize_timeline([
            {
                "data": "2026-12-14T09:30:00-03:00",
                "ativo": "Portal",
                "origem": "Auditoria",
                "mensagem": "Segundo evento",
            },
            {
                "timestamp_utc": "2026-12-14T11:00:00Z",
                "asset": "Servidor",
                "source": "Sistema",
                "summary": "Primeiro evento",
            },
        ])
        self.assertEqual(result["total_normalized"], 2)
        self.assertEqual(result["events"][0]["timestamp_utc"], "2026-12-14T11:00:00Z")
        self.assertEqual(result["events"][1]["source"], "Auditoria")
        self.assertEqual(result["events"][1]["asset"], "Portal")

    def test_epoch_seconds_are_normalized_to_utc(self):
        self.assertEqual(
            normalize_timestamp(0).isoformat(),
            "1970-01-01T00:00:00+00:00",
        )

    def test_naive_or_invalid_dates_are_rejected_not_assigned_local_timezone(self):
        result = normalize_timeline([
            {"data": "2026-12-14T09:30:00"},
            {"data": "not-a-date"},
            {"data": "2026-12-14T09:30:00-03:00"},
        ])
        self.assertEqual(result["total_rejected"], 2)
        self.assertEqual(result["total_normalized"], 1)
        self.assertIn("timezone", result["rejected"][0]["reason"])


class EntityGraphTests(unittest.TestCase):
    def test_anchor_requires_distinct_evidence_artifacts(self):
        events = [
            {
                "event_id": "event-1",
                "evidence_hash": "sha256:artifact-a",
                "entities": [
                    {"type": "account", "value": "analyst@example.test"},
                    {"type": "device", "value": "device-lab-01"},
                ],
            },
            {
                "event_id": "event-2",
                "evidence_hash": "sha256:artifact-a",
                "entities": [{"type": "account", "value": "analyst@example.test"}],
            },
            {
                "event_id": "event-3",
                "evidence_hash": "sha256:artifact-b",
                "entities": [{"type": "account", "value": "analyst@example.test"}],
            },
        ]
        graph = build_entity_graph(events)
        anchors = find_anchors(graph)
        self.assertEqual(len(anchors), 1)
        self.assertEqual(anchors[0]["entity_type"], "account")
        self.assertEqual(anchors[0]["supporting_evidence_count"], 2)
        self.assertEqual(len(graph["edges"]), 1)
        self.assertEqual(graph["edges"][0]["relation"], "co_occurs")

    def test_repeated_events_from_same_artifact_are_not_independent_anchors(self):
        graph = build_entity_graph([
            {
                "event_id": "one",
                "evidence_hash": "same-artifact",
                "entities": [{"type": "account", "value": "shared-account"}],
            },
            {
                "event_id": "two",
                "evidence_hash": "same-artifact",
                "entities": [{"type": "account", "value": "shared-account"}],
            },
        ])
        self.assertEqual(find_anchors(graph), [])

    def test_entity_type_is_part_of_the_identity_key(self):
        graph = build_entity_graph([
            {"entities": [
                {"type": "account", "value": "same-value"},
                {"type": "device", "value": "same-value"},
            ]}
        ])
        self.assertEqual(len(graph["nodes"]), 2)
        self.assertEqual(len(graph["edges"]), 1)

    def test_anchor_threshold_must_be_positive(self):
        with self.assertRaises(ValueError):
            find_anchors({"nodes": []}, minimum_evidence=0)


if __name__ == "__main__":
    unittest.main()
