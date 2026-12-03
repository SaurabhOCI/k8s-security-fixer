"""Run a real scanner (Trivy) on the live objects behind a target and return its findings.

The objects are read from the cluster, cleaned and written to a temporary folder, then
`trivy config` scans them. Rescanning after a fix reads the cluster again, so a clean rescan means
the live object changed, not a file on disk."""

from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

from .kube import Kube, clean

WORKLOAD_KINDS = {"deployment", "daemonset", "statefulset"}


@dataclass(frozen=True)
class Finding:
    id: str           # e.g. KSV-0017
    severity: str
    title: str
    message: str
    kind: str
    name: str
    namespace: str | None

    @property
    def key(self) -> str:
        return f"{self.id}:{self.kind}/{self.name}"

    @property
    def query(self) -> str:
        """What retrieval searches with: the scanner's own words, without its resolution text."""
        return f"{self.title}. {self.message}"

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "key": self.key}


def parse_target(target: str) -> tuple[str, str]:
    kind, _, name = target.partition("/")
    if not kind or not name:
        raise ValueError("a target looks like deployment/frontend")
    return kind.lower(), name


def related_objects(kube: Kube, kind: str, name: str, namespace: str) -> list[dict[str, Any]]:
    """The target, plus the RBAC bindings that give its ServiceAccount permissions."""
    target = kube.get(kind, name, namespace)
    objects = [target]
    if kind in WORKLOAD_KINDS:
        sa = target["spec"]["template"]["spec"].get("serviceAccountName") or "default"
        for binding_kind, ns in (("clusterrolebinding", None), ("rolebinding", namespace)):
            for binding in kube.list(binding_kind, ns):
                if any(
                    s.get("kind") == "ServiceAccount"
                    and s.get("name") == sa
                    and s.get("namespace", namespace) == namespace
                    for s in binding.get("subjects") or []
                ):
                    objects.append(binding)
    return objects


def run_trivy(objects: list[dict[str, Any]], trivy: str = "trivy") -> list[Finding]:
    with tempfile.TemporaryDirectory(prefix="secfix-scan-") as tmp:
        names: dict[str, dict[str, Any]] = {}
        for index, obj in enumerate(objects):
            cleaned = clean(obj)
            cleaned.setdefault("apiVersion", obj.get("apiVersion"))
            cleaned.setdefault("kind", obj.get("kind"))
            file_name = f"{index:02d}-{obj['kind'].lower()}-{obj['metadata']['name']}.yaml"
            Path(tmp, file_name).write_text(yaml.safe_dump(cleaned, sort_keys=False))
            names[file_name] = obj
        proc = subprocess.run(
            [trivy, "config", "--format", "json", "--quiet", tmp],
            capture_output=True, text=True, timeout=600,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"trivy failed: {proc.stderr.strip()[:1000]}")
        return parse_trivy(json.loads(proc.stdout or "{}"), names)


def parse_trivy(report: dict[str, Any], names: dict[str, dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for result in report.get("Results") or []:
        obj = names.get(Path(result.get("Target", "")).name)
        if obj is None:
            continue
        for item in result.get("Misconfigurations") or []:
            if item.get("Status") != "FAIL":
                continue
            finding = Finding(
                id=item["ID"],
                severity=item.get("Severity", "UNKNOWN"),
                title=item.get("Title", ""),
                message=item.get("Message", ""),
                kind=obj["kind"],
                name=obj["metadata"]["name"],
                namespace=obj["metadata"].get("namespace"),
            )
            # Trivy can report one check twice for one object (pod and container level).
            dedupe = (finding.id, finding.kind, finding.name)
            if dedupe in seen:
                continue
            seen.add(dedupe)
            findings.append(finding)
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    return sorted(findings, key=lambda f: (order.get(f.severity, 9), f.kind, f.name, f.id))


def scan_target(kube: Kube, target: str, namespace: str, trivy: str = "trivy") -> list[Finding]:
    kind, name = parse_target(target)
    return run_trivy(related_objects(kube, kind, name, namespace), trivy)


def scan_namespace(kube: Kube, namespace: str, trivy: str = "trivy") -> list[Finding]:
    """Every workload in the namespace and the bindings of their ServiceAccounts."""
    objects: list[dict[str, Any]] = []
    seen: set[str] = set()
    for kind in sorted(WORKLOAD_KINDS):
        for item in kube.list(kind, namespace):
            for obj in related_objects(kube, kind, item["metadata"]["name"], namespace):
                uid = f"{obj['kind']}/{obj['metadata'].get('namespace')}/{obj['metadata']['name']}"
                if uid not in seen:
                    seen.add(uid)
                    objects.append(obj)
    return run_trivy(objects, trivy)
