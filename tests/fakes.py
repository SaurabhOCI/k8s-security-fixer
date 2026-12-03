"""A small in-memory stand-in for kubectl and for Claude, so the loop can be tested without a
cluster or API keys. The scanner is still the real Trivy binary."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import yaml

from secfix.kube import KubeError, is_cluster_scoped

APP = Path(__file__).resolve().parent.parent / "cluster" / "app"
KINDS = {"deployment": "Deployment", "daemonset": "DaemonSet", "statefulset": "StatefulSet",
         "clusterrolebinding": "ClusterRoleBinding", "rolebinding": "RoleBinding", "role": "Role",
         "serviceaccount": "ServiceAccount", "service": "Service", "namespace": "Namespace"}


def kind_of(kind: str) -> str:
    k = kind.lower().rstrip("s") if kind.lower() not in KINDS else kind.lower()
    return KINDS.get(k, kind)


def merge(base: Any, patch: Any) -> Any:
    """Strategic-merge-ish: dicts merge, lists of named dicts merge by name, other lists replace."""
    if isinstance(base, dict) and isinstance(patch, dict):
        out = copy.deepcopy(base)
        for k, v in patch.items():
            out[k] = merge(out.get(k), v) if k in out else copy.deepcopy(v)
        return out
    if isinstance(base, list) and isinstance(patch, list) and all(isinstance(i, dict) and "name" in i for i in patch):
        out = copy.deepcopy(base)
        for item in patch:
            match = next((i for i, b in enumerate(out) if isinstance(b, dict) and b.get("name") == item["name"]), None)
            if match is None:
                out.append(copy.deepcopy(item))
            else:
                out[match] = merge(out[match], item)
        return out
    return copy.deepcopy(patch)


@dataclass
class FakeKube:
    context: str = "kind-secfix"
    objects: dict[tuple[str, str | None, str], dict[str, Any]] = field(default_factory=dict)
    history: dict[tuple[str, str | None, str], list[dict[str, Any]]] = field(default_factory=dict)
    commands: list[list[str]] = field(default_factory=list)
    writes: list[str] = field(default_factory=list)

    @classmethod
    def from_app(cls) -> FakeKube:
        kube = cls()
        for path in sorted(APP.glob("*.yaml")):
            for doc in yaml.safe_load_all(path.read_text()):
                if doc:
                    kube._put(doc)
        return kube

    def _key(self, kind: str, name: str, ns: str | None) -> tuple[str, str | None, str]:
        k = kind_of(kind)
        return (k, None if is_cluster_scoped(k) else ns, name)

    def _put(self, obj: dict[str, Any]) -> None:
        obj = copy.deepcopy(obj)
        obj.setdefault("metadata", {})
        if obj["kind"] not in {"Namespace", "ClusterRoleBinding", "ClusterRole"}:
            obj["metadata"].setdefault("namespace", "shop")
        self.objects[self._key(obj["kind"], obj["metadata"]["name"], obj["metadata"].get("namespace"))] = obj

    # --- the Kube interface -----------------------------------------------------------------

    def run(self, args: list[str], stdin: str | None = None, check: bool = True) -> str:
        self.commands.append(args)
        return f"(fake kubectl output for: {' '.join(args)})\n"

    def get(self, kind: str, name: str, namespace: str | None) -> dict[str, Any]:
        key = self._key(kind, name, namespace)
        if key not in self.objects:
            raise KubeError(f'{kind} "{name}" not found')
        return copy.deepcopy(self.objects[key])

    def list(self, kind: str, namespace: str | None = None) -> list[dict[str, Any]]:
        k = kind_of(kind)
        return [copy.deepcopy(o) for (ok, ns, _), o in self.objects.items()
                if ok == k and (namespace is None or ns == namespace)]

    def patch_preview(self, kind: str, name: str, namespace: str, patch: dict) -> dict[str, Any]:
        return merge(self.get(kind, name, namespace), patch)

    def create_preview(self, manifest: dict[str, Any]) -> dict[str, Any]:
        return copy.deepcopy(manifest)

    def patch(self, kind: str, name: str, namespace: str, patch: dict) -> None:
        key = self._key(kind, name, namespace)
        self.history.setdefault(key, []).append(copy.deepcopy(self.objects[key]))
        self.objects[key] = merge(self.objects[key], patch)
        self.writes.append(f"patch {kind}/{name}")

    def create(self, manifest: dict[str, Any]) -> None:
        self._put(manifest)
        self.writes.append(f"create {manifest['kind']}/{manifest['metadata']['name']}")

    def delete(self, kind: str, name: str, namespace: str | None) -> None:
        self.objects.pop(self._key(kind, name, namespace))
        self.writes.append(f"delete {kind}/{name}")

    def rollout_status(self, kind: str, name: str, namespace: str, timeout_s: int) -> tuple[bool, str]:
        healthy = self._healthy(self.get(kind, name, namespace))
        return healthy, "successfully rolled out" if healthy else "timed out waiting for rollout"

    def rollout_undo(self, kind: str, name: str, namespace: str) -> None:
        key = self._key(kind, name, namespace)
        self.objects[key] = self.history[key].pop()
        self.writes.append(f"undo {kind}/{name}")

    @staticmethod
    def _healthy(obj: dict[str, Any]) -> bool:
        """Redis needs a writable /data when the root filesystem is read-only."""
        spec = obj["spec"]["template"]["spec"]
        for c in spec["containers"]:
            ro = (c.get("securityContext") or {}).get("readOnlyRootFilesystem")
            if ro and "redis" in c["image"]:
                mounts = {m["mountPath"] for m in c.get("volumeMounts") or []}
                if "/data" not in mounts:
                    return False
        return True

    def pods_for(self, kind: str, name: str, namespace: str) -> list[dict[str, Any]]:
        healthy = self._healthy(self.get(kind, name, namespace))
        status = "True" if healthy else "False"
        container = {"name": "main", "restartCount": 0 if healthy else 3,
                     "state": {} if healthy else {"waiting": {"reason": "CrashLoopBackOff"}}}
        return [{"metadata": {"name": f"{name}-abc12"},
                 "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": status}],
                            "containerStatuses": [container]}}]

    def can_i(self, verb: str, resource: str, namespace: str | None, as_user: str) -> bool:
        _, _, ns, sa = as_user.split(":")
        for (kind, bns, _), b in self.objects.items():
            if kind not in {"ClusterRoleBinding", "RoleBinding"}:
                continue
            if not any(s.get("name") == sa and s.get("namespace", bns) == ns for s in b.get("subjects") or []):
                continue
            ref = b["roleRef"]
            if ref["name"] == "cluster-admin":
                return True
            if kind == "RoleBinding" and namespace == bns:
                role = self.objects.get(("Role", bns, ref["name"]))
                for rule in (role or {}).get("rules") or []:
                    if verb in rule.get("verbs", []) and resource in rule.get("resources", []):
                        return True
        return False


# --- a scripted Claude ------------------------------------------------------------------------------


def text(t: str) -> SimpleNamespace:
    return SimpleNamespace(type="text", text=t)


def tool(name: str, args: dict[str, Any], idx: int) -> SimpleNamespace:
    return SimpleNamespace(type="tool_use", id=f"tu_{idx}", name=name, input=args)


class ScriptedClaude:
    """Returns one scripted turn per call. Each turn is a list of (tool name, args)."""

    def __init__(self, turns: list[list[tuple[str, dict[str, Any]]]]) -> None:
        self.turns = turns
        self.seen: list[list[dict[str, Any]]] = []
        self.messages = self

    def create(self, **kwargs: Any) -> SimpleNamespace:
        self.seen.append(kwargs["messages"])
        turn = self.turns.pop(0) if self.turns else []
        blocks = [tool(name, args, i + 100 * len(self.seen)) for i, (name, args) in enumerate(turn)]
        return SimpleNamespace(content=blocks or [text("done")], stop_reason="tool_use" if blocks else "end_turn",
                               usage=SimpleNamespace(input_tokens=1000, output_tokens=200))
