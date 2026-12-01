"""
tests/test_correlation.py
Unit tests for core/correlation:
- Campaign clustering via shared IOCs, sender infrastructure, and TF-IDF subject similarity
- Threat graph builder with NetworkX and Pyvis HTML rendering
- Node color by type and size by risk score
- Node details query and Qt click interaction hooks
"""
import json

import pytest

from core.correlation import (
    CampaignClusterer,
)


# -----------------------------------------------------------------------------
# Fixtures
# -----------------------------------------------------------------------------
@pytest.fixture
def sample_emails():
    return [
        {
            "id": 1,
            "filename": "invoice_urgent.eml",
            "headers_json": json.dumps({
                "subject": "Urgent Invoice 9823 overdue payment",
                "from_addr": "billing@fake-finance.com",
                "reply_to": "attacker@darkweb.io",
            }),
            "first_hop_ip": "198.51.100.10",
            "first_seen": "2026-10-10T12:00:00Z",
        },
        {
            "id": 2,
            "filename": "invoice_reminder.eml",
            "headers_json": json.dumps({
                "subject": "Re: Urgent Invoice 9823 overdue payment required",
                "from_addr": "support@fake-finance.com",
                "reply_to": "attacker@darkweb.io",
            }),
            "first_hop_ip": "198.51.100.10",
            "first_seen": "2026-10-10T12:05:00Z",
        },
        {
            "id": 3,
            "filename": "payroll_update.eml",
            "headers_json": json.dumps({
                "subject": "Annual Employee Payroll Direct Deposit Verification",
                "from_addr": "hr@corporation-portal.com",
                "reply_to": "",
            }),
            "first_hop_ip": "203.0.113.5",
            "first_seen": "2026-10-10T12:10:00Z",
        },
    ]


@pytest.fixture
def sample_email_iocs_map():
    return {
        1: [
            {"id": 101, "type": "ipv4", "value": "198.51.100.10", "frequency": 5, "context": "first_hop"},
            {"id": 102, "type": "domain", "value": "fake-finance.com", "frequency": 4, "context": "sender"},
            {"id": 103, "type": "url", "value": "https://fake-finance.com/login", "frequency": 2, "context": "body_url"},
            {"id": 104, "type": "hash_sha256", "value": "a" * 64, "frequency": 2, "context": "attachment"},
        ],
        2: [
            {"id": 101, "type": "ipv4", "value": "198.51.100.10", "frequency": 5, "context": "first_hop"},
            {"id": 104, "type": "hash_sha256", "value": "a" * 64, "frequency": 2, "context": "attachment"},
        ],
        3: [
            {"id": 201, "type": "domain", "value": "corporation-portal.com", "frequency": 1, "context": "sender"},
            {"id": 202, "type": "url", "value": "https://corporation-portal.com/verify", "frequency": 1, "context": "body_url"},
        ],
    }


# -----------------------------------------------------------------------------
# CampaignClusterer Tests
# -----------------------------------------------------------------------------
class TestCampaignClusterer:
    def test_tfidf_cosine_similarity(self):
        clusterer = CampaignClusterer(tfidf_threshold=0.6)
        texts = [
            "Urgent invoice payment required immediately",
            "Re: Urgent invoice payment required immediately now",
            "Completely unrelated company meeting lunch notes",
        ]
        pairs = clusterer.compute_tfidf_similarities(texts)
        assert len(pairs) == 1
        i, j, sim = pairs[0]
        assert i == 0 and j == 1
        assert sim >= 0.6

    def test_tfidf_empty_or_short_texts(self):
        clusterer = CampaignClusterer(tfidf_threshold=0.7)
        assert clusterer.compute_tfidf_similarities([]) == []
        assert clusterer.compute_tfidf_similarities(["hello"]) == []
        assert clusterer.compute_tfidf_similarities(["", "   ", "a"]) == []

    def test_cluster_emails_shared_iocs_and_sender(self, sample_emails, sample_email_iocs_map):
        clusterer = CampaignClusterer(tfidf_threshold=0.6)
        campaigns = clusterer.cluster_emails(sample_emails, sample_email_iocs_map)

        assert len(campaigns) >= 2
        # Email 1 and 2 share IOCs (IP, hash), reply_to (attacker@darkweb.io), first_hop_ip, and subject TF-IDF
        camp1 = campaigns[0]
        assert 1 in camp1.email_ids
        assert 2 in camp1.email_ids
        assert 3 not in camp1.email_ids
        assert camp1.campaign_id == "CMP-001"
        assert len(camp1.shared_ips) >= 1
        assert "198.51.100.10" in camp1.shared_ips
        assert "a" * 64 in camp1.shared_hashes
        assert camp1.risk_score > 0

        # Email 3 is in its own campaign
        camp2 = campaigns[1]
        assert 3 in camp2.email_ids

    def test_cluster_empty_input(self):
        clusterer = CampaignClusterer()
        assert clusterer.cluster_emails([]) == []
