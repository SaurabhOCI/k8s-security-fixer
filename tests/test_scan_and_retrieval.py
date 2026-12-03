import shutil

import pytest

from secfix.retrieval import BM25, rank_of_gold
from secfix.scan import scan_namespace, scan_target
from secfix.settings import load_cards

from .fakes import FakeKube

needs_trivy = pytest.mark.skipif(shutil.which("trivy") is None, reason="trivy not installed")


@needs_trivy
def test_scan_target_includes_rbac_binding_of_its_service_account():
    findings = scan_target(FakeKube.from_app(), "deployment/backend", "shop")
    assert "KSV-0111:ClusterRoleBinding/backend-sa-admin" in {f.key for f in findings}


@needs_trivy
def test_frontend_has_the_planted_findings():
    ids = {f.id for f in scan_target(FakeKube.from_app(), "deployment/frontend", "shop")}
    assert {"KSV-0017", "KSV-0001", "KSV-0012"} <= ids


@needs_trivy
def test_every_finding_has_a_card():
    cards = load_cards()
    covered = {cid for c in cards for cid in c.covers}
    findings = scan_namespace(FakeKube.from_app(), "shop")
    assert findings and not [f.id for f in findings if f.id not in covered]


@needs_trivy
def test_bm25_baseline_runs():
    cards = load_cards()
    bm25 = BM25(cards)
    findings = scan_namespace(FakeKube.from_app(), "shop")
    ranks = [rank_of_gold([c for c, _ in bm25.search(f.query, len(cards))], f.id) for f in findings]
    assert all(r is not None for r in ranks)


def test_cards_never_leak_check_ids_into_ranked_text():
    for card in load_cards():
        assert "KSV" not in card.body
