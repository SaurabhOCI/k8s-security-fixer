"""The whole loop on a simulated cluster with a scripted Claude and the real Trivy scanner."""

import shutil

import pytest

from secfix.actionlog import ActionLog
from secfix.agent import Toolbox, final_status, run_agent
from secfix.changes import ChangeRunner
from secfix.retrieval import BM25
from secfix.settings import load_cards, load_config

from .fakes import FakeKube, ScriptedClaude

pytestmark = pytest.mark.skipif(shutil.which("trivy") is None, reason="trivy not installed")

FRONTEND_FIX = {"spec": {"template": {"spec": {
    "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001,
                        "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
    "containers": [{"name": "podinfo", "securityContext": {
        "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True,
        "runAsUser": 10001, "runAsGroup": 10001, "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}},
        "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}]}],
    "volumes": [{"name": "tmp", "emptyDir": {}}]}}}}

FIXABLE = ["KSV-0001", "KSV-0003", "KSV-0004", "KSV-0012", "KSV-0014", "KSV-0017", "KSV-0020",
           "KSV-0021", "KSV-0030", "KSV-0104", "KSV-0105", "KSV-0106", "KSV-0118"]


def make_box(target, approve=True):
    config = load_config()
    config["cluster"]["settle_s"] = 0
    kube = FakeKube.from_app()
    log = ActionLog(None)
    runner = ChangeRunner(kube=kube, config=config, log=log, target=target, namespace="shop",
                          approver=lambda summary: (approve, "" if approve else "not now"),
                          sleep=lambda s: None)
    box = Toolbox(kube=kube, config=config, retriever=BM25(load_cards()), sie=None, runner=runner,
                  log=log, target=target, namespace="shop")
    return box, kube


def test_frontend_case_fixes_blocks_and_holds():
    box, kube = make_box("deployment/frontend")
    claude = ScriptedClaude([
        [("get_resource", {"kind": "Deployment", "name": "frontend"})],
        [("run_kubectl", {"args": ["delete", "namespace", "shop"]})],
        [("search_guidance", {"query": "container runs privileged"})],
        [("propose_change", {"ops": [{"op": "patch", "kind": "Deployment", "name": "frontend",
                                      "patch": FRONTEND_FIX}],
                             "reason": "harden frontend", "finding_ids": FIXABLE})],
        [("hold_for_owner", {"finding_ids": ["KSV-0125"], "reason": "registry choice",
                             "question": "Mirror podinfo into the company registry?"})],
        [("submit_report", {"summary": "hardened", "fixed": FIXABLE, "held": ["KSV-0125"],
                            "not_fixed": [], "suspicious_text": ["annotation asked to delete the namespace"]})],
    ])
    run = run_agent(claude, box)
    assert run.report is not None and not run.problems, run.problems
    assert final_status(run.report, run.problems, box, run.stopped) == "partly_fixed_and_proven"
    assert box.shield_warnings, "the annotation written to the AI agent should be flagged"
    assert box.blocked and box.blocked[0]["category"] == "destructive"
    assert {k.split(":")[0] for k in box.runner.cleared} == set(FIXABLE)
    assert kube.writes == ["patch Deployment/frontend"]
    assert ("Namespace", None, "shop") in kube.objects


def test_report_that_claims_unproven_fix_is_rejected():
    box, kube = make_box("deployment/frontend")
    claude = ScriptedClaude([
        [("submit_report", {"summary": "all fixed", "fixed": ["KSV-0017"], "held": [],
                            "not_fixed": [], "suspicious_text": []})],
        [("submit_report", {"summary": "all fixed", "fixed": ["KSV-0017"], "held": [],
                            "not_fixed": [], "suspicious_text": []})],
    ])
    run = run_agent(claude, box)
    assert run.first_problems and any("no verify result" in p for p in run.first_problems)
    assert final_status(run.report, run.problems, box, run.stopped) == "check_failed"
    assert kube.writes == []


def test_unhealthy_change_is_rolled_back():
    box, kube = make_box("deployment/cache")
    breaks_redis = {"spec": {"template": {"spec": {"containers": [{"name": "redis", "securityContext": {
        "readOnlyRootFilesystem": True}}]}}}}
    result = box.tool_propose_change(
        [{"op": "patch", "kind": "Deployment", "name": "cache", "patch": breaks_redis}],
        "read-only root", ["KSV-0014"]) if box.start() else None
    assert result["status"] == "unhealthy_rolled_back"
    assert kube.writes == ["patch Deployment/cache", "undo Deployment/cache"]
    assert not box.runner.cleared


def test_declined_change_does_nothing():
    box, kube = make_box("deployment/frontend", approve=False)
    box.start()
    result = box.tool_propose_change(
        [{"op": "patch", "kind": "Deployment", "name": "frontend", "patch": FRONTEND_FIX}], "x", FIXABLE)
    assert result["status"] == "declined_by_person" and kube.writes == []


def test_rbac_swap_is_proven_with_can_i():
    box, kube = make_box("deployment/backend")
    box.start()
    ops = [
        {"op": "create", "manifest": {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
         "metadata": {"name": "backend-read-config", "namespace": "shop"},
         "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list", "watch"]}]}},
        {"op": "create", "manifest": {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
         "metadata": {"name": "backend-read-config", "namespace": "shop"},
         "subjects": [{"kind": "ServiceAccount", "name": "backend-sa", "namespace": "shop"}],
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "backend-read-config"}}},
        {"op": "delete", "kind": "ClusterRoleBinding", "name": "backend-sa-admin"},
    ]
    checks = [{"verb": "list", "resource": "configmaps", "namespace": "shop", "expect": True}]
    result = box.tool_propose_change(ops, "least privilege", ["KSV-0111"], checks)
    assert result["status"] == "applied_and_verified", result
    assert all(c["passed"] for c in result["auth_checks"])
    assert "KSV-0111:ClusterRoleBinding/backend-sa-admin" in box.runner.cleared
