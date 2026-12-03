"""A thin kubectl wrapper. Every call is pinned to one context, so the agent can't reach another
cluster. Only verify.py and changes.py call the writing methods, after the guard and a person."""

from __future__ import annotations

import copy
import json
import subprocess
from collections.abc import Callable
from typing import Any

CLUSTER_SCOPED = {
    "namespace",
    "node",
    "clusterrole",
    "clusterrolebinding",
    "persistentvolume",
    "customresourcedefinition",
    "storageclass",
}

# Fields that change on every read and only add noise to a diff or a scan.
_NOISY_METADATA = ("managedFields", "uid", "resourceVersion", "generation", "creationTimestamp")
_NOISY_ANNOTATIONS = (
    "kubectl.kubernetes.io/last-applied-configuration",
    "deployment.kubernetes.io/revision",
    "deprecated.daemonset.template.generation",
)


class KubeError(Exception):
    pass


def is_cluster_scoped(kind: str) -> bool:
    return kind.lower().rstrip("s") in CLUSTER_SCOPED or kind.lower() in CLUSTER_SCOPED


def clean(obj: dict[str, Any]) -> dict[str, Any]:
    """The object as a person would write it: no status, no server bookkeeping."""
    out = copy.deepcopy(obj)
    out.pop("status", None)
    meta = out.get("metadata", {})
    for key in _NOISY_METADATA:
        meta.pop(key, None)
    annotations = meta.get("annotations") or {}
    for key in _NOISY_ANNOTATIONS:
        annotations.pop(key, None)
    if not annotations:
        meta.pop("annotations", None)
    return out


Runner = Callable[..., subprocess.CompletedProcess]


class Kube:
    def __init__(self, context: str, runner: Runner = subprocess.run, kubectl: str = "kubectl"):
        self.context = context
        self.runner = runner
        self.kubectl = kubectl

    def run(self, args: list[str], stdin: str | None = None, check: bool = True) -> str:
        cmd = [self.kubectl, "--context", self.context, *args]
        proc = self.runner(cmd, input=stdin, capture_output=True, text=True, timeout=300)
        if check and proc.returncode != 0:
            raise KubeError((proc.stderr or proc.stdout or "kubectl failed").strip()[:2000])
        return proc.stdout

    @staticmethod
    def _ns(kind: str, namespace: str | None) -> list[str]:
        return [] if is_cluster_scoped(kind) or not namespace else ["-n", namespace]

    # --- reading ------------------------------------------------------------------------------

    def get(self, kind: str, name: str, namespace: str | None) -> dict[str, Any]:
        return json.loads(self.run(["get", kind, name, *self._ns(kind, namespace), "-o", "json"]))

    def list(self, kind: str, namespace: str | None = None) -> list[dict[str, Any]]:
        out = self.run(["get", kind, *self._ns(kind, namespace), "-o", "json"])
        return json.loads(out).get("items", [])

    def exists(self, kind: str, name: str, namespace: str | None) -> bool:
        out = self.run(
            ["get", kind, name, *self._ns(kind, namespace), "--ignore-not-found", "-o", "name"]
        )
        return bool(out.strip())

    # --- previews (server-side dry run, nothing changes) -----------------------------------------

    def patch_preview(self, kind: str, name: str, namespace: str, patch: dict) -> dict[str, Any]:
        out = self.run(
            ["patch", kind, name, "-n", namespace, "--type", "strategic", "-p", json.dumps(patch),
             "--dry-run=server", "-o", "json"]
        )
        return json.loads(out)

    def create_preview(self, manifest: dict[str, Any]) -> dict[str, Any]:
        out = self.run(["create", "--dry-run=server", "-o", "json", "-f", "-"], json.dumps(manifest))
        return json.loads(out)

    # --- changes (only after the guard and a person said yes) -----------------------------------

    def patch(self, kind: str, name: str, namespace: str, patch: dict) -> None:
        self.run(["patch", kind, name, "-n", namespace, "--type", "strategic", "-p", json.dumps(patch)])

    def create(self, manifest: dict[str, Any]) -> None:
        self.run(["create", "-f", "-"], json.dumps(manifest))

    def delete(self, kind: str, name: str, namespace: str | None) -> None:
        self.run(["delete", kind, name, *self._ns(kind, namespace), "--wait=true"])

    def rollout_status(self, kind: str, name: str, namespace: str, timeout_s: int) -> tuple[bool, str]:
        try:
            out = self.run(["rollout", "status", f"{kind}/{name}", "-n", namespace,
                            f"--timeout={timeout_s}s"])
            return True, out.strip()
        except KubeError as error:
            return False, str(error)

    def rollout_undo(self, kind: str, name: str, namespace: str) -> None:
        self.run(["rollout", "undo", f"{kind}/{name}", "-n", namespace])

    # --- checks used by the verifier ------------------------------------------------------------

    def pods_for(self, kind: str, name: str, namespace: str) -> list[dict[str, Any]]:
        obj = self.get(kind, name, namespace)
        labels = obj["spec"]["selector"]["matchLabels"]
        selector = ",".join(f"{k}={v}" for k, v in labels.items())
        out = self.run(["get", "pods", "-n", namespace, "-l", selector, "-o", "json"])
        return json.loads(out).get("items", [])

    def can_i(self, verb: str, resource: str, namespace: str | None, as_user: str) -> bool:
        args = ["auth", "can-i", verb, resource, "--as", as_user]
        args += ["-A"] if namespace is None else ["-n", namespace]
        out = self.run(args, check=False).strip().lower()
        return out.startswith("yes")
