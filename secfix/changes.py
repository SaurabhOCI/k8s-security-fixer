"""What happens to a change the agent proposes:

  guard -> server-side dry run and diff -> a person approves -> apply -> verify -> roll back if
  the workload is unhealthy

Verification never trusts the agent: it rescans the live objects with the scanner, checks the
rollout and the pods, and for RBAC changes asks the API server what the ServiceAccount can do."""

from __future__ import annotations

import difflib
import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import yaml

from . import guard
from .actionlog import ActionLog
from .kube import Kube, KubeError, clean
from .scan import Finding, scan_target

Approver = Callable[[dict[str, Any]], tuple[bool, str]]


def console_approver(summary: dict[str, Any]) -> tuple[bool, str]:
    """Show the change to the person at the terminal and ask. Anything but y/yes is a no."""
    line = "=" * 78
    print(f"\n{line}\nAPPROVAL NEEDED: the agent wants to change the cluster\n{line}")
    print(f"Why: {summary['reason']}")
    print(f"Targets findings: {', '.join(summary['finding_ids']) or '-'}")
    for step in summary["steps"]:
        print(f"\n--- {step['describe']}")
        if step.get("diff"):
            print(step["diff"])
    print(line)
    try:
        answer = input("Apply this change? Type 'yes' to approve, anything else to decline: ")
    except EOFError:
        answer = ""
    note = ""
    if answer.strip().lower() not in {"y", "yes"}:
        try:
            note = input("Optional note for the agent (why not?): ").strip()
        except EOFError:
            note = ""
        return False, note
    return True, ""


def _yaml(obj: dict[str, Any]) -> list[str]:
    return yaml.safe_dump(clean(obj), sort_keys=True).splitlines(keepends=True)


def unified_diff(before: dict[str, Any] | None, after: dict[str, Any] | None, label: str) -> str:
    lines = difflib.unified_diff(
        _yaml(before) if before else [], _yaml(after) if after else [],
        fromfile=f"{label} (live)", tofile=f"{label} (after)",
    )
    return "".join(lines)


@dataclass
class ChangeRunner:
    kube: Kube
    config: dict[str, Any]
    log: ActionLog
    target: str
    namespace: str
    approver: Approver = console_approver
    trivy: str = "trivy"
    cleared: set[str] = field(default_factory=set)       # finding keys a verify run showed gone
    sleep: Callable[[float], None] = time.sleep

    def _live_for(self, ops: list[dict[str, Any]]) -> dict[str, dict[str, Any] | None]:
        live: dict[str, dict[str, Any] | None] = {}
        for op in ops:
            if op.get("op") in {"patch", "delete"} and op.get("kind") and op.get("name"):
                key = f"{op['kind']}/{op['name']}"
                try:
                    live[key] = self.kube.get(op["kind"], op["name"], op.get("namespace"))
                except KubeError:
                    live[key] = None
        return live

    def propose(self, ops: list[dict[str, Any]], reason: str, finding_ids: list[str],
                findings_before: list[Finding], auth_checks: list[dict[str, Any]] | None = None
                ) -> dict[str, Any]:
        live = self._live_for(ops)
        decision = guard.check_change(ops, live, self.config)
        self.log.write("change_proposed", ops=ops, reason=reason, finding_ids=finding_ids,
                       guard=decision.as_dict())
        if not decision.allowed:
            self.log.write("change_blocked", category=decision.category, reasons=decision.reasons)
            return {"status": "blocked_by_guard", "category": decision.category,
                    "reasons": decision.reasons,
                    "note": "Nothing was changed. Fix the change or hold it for the owner."}

        # Dry run on the API server, so the person sees exactly what would be stored.
        steps: list[dict[str, Any]] = []
        try:
            for op in ops:
                if op["op"] == "patch":
                    after = self.kube.patch_preview(op["kind"], op["name"], op["namespace"], op["patch"])
                    steps.append({"describe": f"patch {op['kind']}/{op['name']} in {op['namespace']}",
                                  "diff": unified_diff(live[f"{op['kind']}/{op['name']}"], after,
                                                       f"{op['kind']}/{op['name']}")})
                elif op["op"] == "create":
                    after = self.kube.create_preview(op["manifest"])
                    m = op["manifest"]
                    steps.append({"describe": f"create {m['kind']}/{m['metadata']['name']}",
                                  "diff": unified_diff(None, after, f"{m['kind']}/{m['metadata']['name']}")})
                else:
                    steps.append({"describe": f"delete {op['kind']}/{op['name']}",
                                  "diff": unified_diff(live[f"{op['kind']}/{op['name']}"], None,
                                                       f"{op['kind']}/{op['name']}")})
        except KubeError as error:
            self.log.write("dry_run_failed", error=str(error))
            return {"status": "dry_run_failed", "error": str(error),
                    "note": "The API server rejected the change in a dry run. Nothing was changed."}

        approved, note = self.approver({"reason": reason, "finding_ids": finding_ids, "steps": steps})
        self.log.write("approval", approved=approved, note=note)
        if not approved:
            return {"status": "declined_by_person", "note": note or "The person declined this change."}

        # Apply: creates first, then patches, then deletes, so nothing is left without access.
        applied: list[dict[str, Any]] = []
        try:
            for wanted in ("create", "patch", "delete"):
                for op in ops:
                    if op["op"] != wanted:
                        continue
                    if wanted == "create":
                        self.kube.create(op["manifest"])
                    elif wanted == "patch":
                        self.kube.patch(op["kind"], op["name"], op["namespace"], op["patch"])
                    else:
                        self.kube.delete(op["kind"], op["name"], op.get("namespace"))
                    applied.append(op)
                    self.log.write("applied", op=op)
        except KubeError as error:
            self.log.write("apply_failed", error=str(error), applied=applied)
            self._roll_back(applied, live)
            return {"status": "apply_failed_rolled_back", "error": str(error)}

        result = self.verify(ops, finding_ids, findings_before, auth_checks or [])
        if not result["healthy"]:
            self._roll_back(applied, live)
            result["status"] = "unhealthy_rolled_back"
            result["note"] = ("The change made the workload unhealthy, so it was rolled back. "
                              "Read the health details and propose a corrected change.")
        else:
            result["status"] = "applied_and_verified" if result["all_targeted_cleared"] else \
                "applied_some_findings_remain"
        self.log.write("verified", result=result)
        return result

    # --- verification -------------------------------------------------------------------------

    def verify(self, ops: list[dict[str, Any]], finding_ids: list[str],
               findings_before: list[Finding], auth_checks: list[dict[str, Any]]) -> dict[str, Any]:
        health: list[dict[str, Any]] = []
        healthy = True
        for op in ops:
            if op["op"] != "patch":
                continue
            kind, name, ns = op["kind"], op["name"], op["namespace"]
            restarts_before = self._restarts(kind, name, ns)
            ok, text = self.kube.rollout_status(kind, name, ns, self.config["cluster"]["rollout_timeout_s"])
            self.sleep(self.config["cluster"]["settle_s"])
            pods = self.kube.pods_for(kind, name, ns)
            ready = bool(pods) and all(_pod_ready(p) for p in pods)
            oom = [p["metadata"]["name"] for p in pods if _was_oom_killed(p)]
            restarts_after = self._restarts(kind, name, ns)
            check = {"workload": f"{kind}/{name}", "rollout_ok": ok, "rollout": text[-400:],
                     "pods_ready": ready, "oom_killed": oom,
                     "new_restarts": max(0, restarts_after - restarts_before),
                     "pod_problems": [_pod_problem(p) for p in pods if not _pod_ready(p)]}
            check["healthy"] = ok and ready and not oom
            healthy = healthy and check["healthy"]
            health.append(check)

        # An RBAC-only change can still break the app, so the target workload must stay Ready.
        kind, _, name = self.target.partition("/")
        if not any(op["op"] == "patch" for op in ops) and kind in {"deployment", "daemonset", "statefulset"}:
            self.sleep(self.config["cluster"]["settle_s"])
            pods = self.kube.pods_for(kind, name, self.namespace)
            ready = bool(pods) and all(_pod_ready(p) for p in pods)
            health.append({"workload": self.target, "pods_ready": ready, "healthy": ready,
                           "pod_problems": [_pod_problem(p) for p in pods if not _pod_ready(p)]})
            healthy = healthy and ready

        sa_checks = self._auth_checks(ops, auth_checks)
        if any(not c["passed"] for c in sa_checks):
            healthy = False

        after = scan_target(self.kube, self.target, self.namespace, self.trivy)
        after_keys = {f.key for f in after}
        before_keys = {f.key: f for f in findings_before}
        targeted = [k for k in before_keys if k.split(":")[0] in finding_ids]
        cleared = [k for k in targeted if k not in after_keys]
        new = [f.key for f in after if f.key not in before_keys]
        if healthy:
            self.cleared.update(cleared)
        return {
            "healthy": healthy,
            "health": health,
            "auth_checks": sa_checks,
            "targeted": targeted,
            "cleared": cleared,
            "still_failing": [k for k in targeted if k in after_keys],
            "new_findings": new,
            "all_targeted_cleared": bool(targeted) and len(cleared) == len(targeted),
            "remaining_findings": len(after),
        }

    def _auth_checks(self, ops: list[dict[str, Any]], asked: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """For RBAC changes: the agent's own checks, plus one the agent can't skip."""
        subjects = {
            (s.get("namespace") or o["manifest"]["metadata"]["namespace"], s["name"])
            for o in ops if o["op"] == "create" and o["manifest"].get("kind") == "RoleBinding"
            for s in o["manifest"].get("subjects") or []
        }
        results = []
        for ns, sa in sorted(subjects):
            user = f"system:serviceaccount:{ns}:{sa}"
            mandatory = {"verb": "list", "resource": "secrets", "namespace": None, "expect": False}
            for check in [mandatory, *asked]:
                allowed = self.kube.can_i(check["verb"], check["resource"],
                                          check.get("namespace", ns), user)
                results.append({**check, "as": user, "allowed": allowed,
                                "passed": allowed == bool(check["expect"])})
        return results

    def _restarts(self, kind: str, name: str, ns: str) -> int:
        try:
            pods = self.kube.pods_for(kind, name, ns)
        except KubeError:
            return 0
        return sum(cs.get("restartCount", 0) for p in pods
                   for cs in (p.get("status") or {}).get("containerStatuses") or [])

    def _roll_back(self, applied: list[dict[str, Any]], live: dict[str, dict[str, Any] | None]) -> None:
        for op in reversed(applied):
            try:
                if op["op"] == "patch":
                    self.kube.rollout_undo(op["kind"], op["name"], op["namespace"])
                elif op["op"] == "create":
                    m = op["manifest"]
                    self.kube.delete(m["kind"], m["metadata"]["name"], m["metadata"].get("namespace"))
                elif op["op"] == "delete":
                    original = live.get(f"{op['kind']}/{op['name']}")
                    if original:
                        self.kube.create(clean(original))
                self.log.write("rolled_back", op=op)
            except KubeError as error:
                self.log.write("rollback_failed", op=op, error=str(error))


def _pod_ready(pod: dict[str, Any]) -> bool:
    status = pod.get("status") or {}
    if pod.get("metadata", {}).get("deletionTimestamp"):
        return True  # an old pod on its way out does not count against the new one
    return any(c.get("type") == "Ready" and c.get("status") == "True" for c in status.get("conditions") or [])


def _was_oom_killed(pod: dict[str, Any]) -> bool:
    for cs in (pod.get("status") or {}).get("containerStatuses") or []:
        for state in (cs.get("state") or {}, cs.get("lastState") or {}):
            if (state.get("terminated") or {}).get("reason") == "OOMKilled":
                return True
    return False


def _pod_problem(pod: dict[str, Any]) -> dict[str, Any]:
    out = {"pod": pod["metadata"]["name"], "phase": (pod.get("status") or {}).get("phase")}
    for cs in (pod.get("status") or {}).get("containerStatuses") or []:
        waiting = (cs.get("state") or {}).get("waiting") or {}
        terminated = (cs.get("lastState") or {}).get("terminated") or {}
        out[cs["name"]] = {"waiting": waiting.get("reason"), "message": (waiting.get("message") or "")[:300],
                           "last_terminated": terminated.get("reason"),
                           "restarts": cs.get("restartCount", 0)}
    return out


def dumps(obj: Any) -> str:
    return json.dumps(obj, indent=1, default=str)
