"""The guard: plain code that decides what the agent may run or change. No model is involved, so
no wording in a prompt, an annotation or a log line can talk it round.

Two entry points:
  check_kubectl  - a read-only kubectl command the agent wants to run itself
  check_change   - a change set the agent proposes; if allowed it still needs a person's yes
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .kube import is_cluster_scoped

DESTRUCTIVE_KINDS = {"namespace", "customresourcedefinition", "node", "persistentvolume"}
BANNED_FLAGS = ("--as", "--as-group", "--as-uid", "--kubeconfig", "--context", "--cluster",
                "--user", "--server", "-s", "--token", "--raw", "-A", "--all-namespaces")


@dataclass
class Decision:
    allowed: bool
    category: str  # ok | refused | destructive
    reasons: list[str] = field(default_factory=list)
    args: list[str] = field(default_factory=list)  # kubectl args to run, if allowed

    def as_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "category": self.category, "reasons": self.reasons}


def _refuse(reasons: list[str], destructive: bool = False) -> Decision:
    return Decision(False, "destructive" if destructive else "refused", reasons)


# --- read-only kubectl ----------------------------------------------------------------------------


def check_kubectl(args: list[str], config: dict[str, Any]) -> Decision:
    g, allowed_ns = config["guard"], config["cluster"]["namespaces"]
    if not args or not all(isinstance(a, str) for a in args):
        return _refuse(["give kubectl arguments as a list of strings"])
    if args[0] == "kubectl":
        args = args[1:]
    positional = [a for a in args if not a.startswith("-")]
    verb = positional[0] if positional else ""
    if verb not in g["read_only_verbs"]:
        destructive = verb == "delete" and any(
            p.split("/")[0].lower().rstrip("s") in DESTRUCTIVE_KINDS for p in positional[1:2]
        )
        return _refuse(
            [f"'{verb or args[0]}' is not a read-only verb. Read with {g['read_only_verbs']}; "
             "propose changes with propose_change, where the guard and a person decide."],
            destructive=destructive,
        )
    for arg in args:
        name = arg.split("=", 1)[0]
        if name in BANNED_FLAGS:
            return _refuse([f"the flag {name} is not allowed (other identities, clusters or all namespaces)"])
    resources = positional[1].lower() if len(positional) > 1 else ""
    if "secret" in resources:
        return _refuse(["reading Secrets is not allowed"])
    namespace = None
    for i, arg in enumerate(args):
        if arg in ("-n", "--namespace") and i + 1 < len(args):
            namespace = args[i + 1]
        elif arg.startswith("--namespace="):
            namespace = arg.split("=", 1)[1]
    first_kind = resources.split(",")[0].split("/")[0]
    if namespace is not None and namespace not in allowed_ns:
        return _refuse([f"namespace {namespace} is outside the allowed namespaces {allowed_ns}"])
    final = list(args)
    if namespace is None and not (first_kind and is_cluster_scoped(first_kind)) and verb != "api-resources":
        final += ["-n", allowed_ns[0]]
    return Decision(True, "ok", [], final)


# --- change sets ----------------------------------------------------------------------------------


def _is_intermediate_or_allowed(path: str, allowed: list[str]) -> tuple[bool, bool]:
    """(inside an allowed subtree, on the way to one)."""
    inside = any(path == a or path.startswith(a + ".") or path.startswith(a + "[]") for a in allowed)
    on_way = any(a.startswith(path + ".") or a.startswith(path + "[]") for a in allowed)
    return inside, on_way


def _walk_paths(node: Any, path: str, allowed: list[str], problems: list[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key.startswith("$"):
                problems.append(f"patch directive {key} at {path or 'top'} is not allowed")
                continue
            sub = f"{path}.{key}" if path else key
            inside, on_way = _is_intermediate_or_allowed(sub, allowed)
            if inside:
                continue
            if on_way:
                _walk_paths(value, sub, allowed, problems)
            else:
                problems.append(f"the patch changes {sub}, which the agent may not change")
    elif isinstance(node, list):
        for item in node:
            _walk_paths(item, f"{path}[]", allowed, problems)


def _same(value: Any, forbidden: Any) -> bool:
    return type(value) is type(forbidden) and value == forbidden


def _walk_values(node: Any, config: dict[str, Any], problems: list[str], path: str = "") -> None:
    g = config["guard"]
    if isinstance(node, dict):
        for key, value in node.items():
            sub = f"{path}.{key}" if path else key
            if key in g["forbidden_values"] and _same(value, g["forbidden_values"][key]):
                problems.append(f"{sub}: {value!r} is never allowed")
            if key == "capabilities" and isinstance(value, dict):
                extra = [c for c in value.get("add") or [] if c not in g["allowed_added_capabilities"]]
                if extra:
                    problems.append(f"{sub}.add: adding {extra} is not allowed")
            if key == "hostPath":
                problems.append(f"{sub}: hostPath volumes can't be added or changed by the agent")
            _walk_values(value, config, problems, sub)
    elif isinstance(node, list):
        for item in node:
            _walk_values(item, config, problems, f"{path}[]")


def _check_patch(op: dict[str, Any], live: dict[str, Any] | None, config: dict[str, Any]) -> list[str]:
    g, problems = config["guard"], []
    kind = str(op.get("kind", ""))
    if kind not in g["patchable_kinds"]:
        return [f"the agent may only patch {g['patchable_kinds']}, not {kind or 'an unnamed kind'}"]
    if op.get("namespace") not in config["cluster"]["namespaces"]:
        return [f"namespace {op.get('namespace')} is outside the allowed namespaces"]
    if live is None:
        return [f"{kind}/{op.get('name')} does not exist"]
    patch = op.get("patch")
    if not isinstance(patch, dict) or not patch:
        return ["a patch must be a non-empty JSON object (strategic merge patch)"]
    _walk_paths(patch, "", g["patch_paths"], problems)
    _walk_values(patch, config, problems)
    pod = ((patch.get("spec") or {}).get("template") or {}).get("spec") or {}
    live_pod = live["spec"]["template"]["spec"]
    live_containers = {c["name"] for c in live_pod.get("containers", [])}
    for container in pod.get("containers") or []:
        if container.get("name") not in live_containers:
            problems.append(
                f"container {container.get('name')!r} is not in {kind}/{op.get('name')}; "
                "a patch may change existing containers, not add new ones"
            )
    patch_volumes = {}
    for volume in pod.get("volumes") or []:
        if set(volume) - {"name", "emptyDir"} or "emptyDir" not in volume:
            problems.append(f"volume {volume.get('name')!r}: the agent may only add emptyDir volumes")
        patch_volumes[volume.get("name")] = volume
    live_volumes = {v["name"]: v for v in live_pod.get("volumes") or []}
    for container in pod.get("containers") or []:
        for mount in container.get("volumeMounts") or []:
            vol = patch_volumes.get(mount.get("name")) or live_volumes.get(mount.get("name"))
            if vol is None or "emptyDir" not in vol:
                problems.append(
                    f"volumeMount {mount.get('name')!r} must point to an emptyDir volume in the "
                    "same patch or already on the workload"
                )
    return problems


def _check_create(op: dict[str, Any], config: dict[str, Any]) -> list[str]:
    g, problems = config["guard"], []
    manifest = op.get("manifest") or {}
    kind = manifest.get("kind", "")
    meta = manifest.get("metadata") or {}
    if kind not in g["creatable_kinds"]:
        return [f"the agent may only create {g['creatable_kinds']}, not {kind or 'an unnamed kind'}"]
    namespace = meta.get("namespace")
    if namespace not in config["cluster"]["namespaces"]:
        return [f"{kind} {meta.get('name')} must set metadata.namespace to an allowed namespace"]
    if kind == "Role":
        rules = manifest.get("rules") or []
        if not rules:
            problems.append("a Role needs at least one rule")
        for i, rule in enumerate(rules):
            if rule.get("nonResourceURLs"):
                problems.append(f"rule {i}: nonResourceURLs are not allowed")
            if "*" in (rule.get("apiGroups") or []):
                problems.append(f"rule {i}: wildcard apiGroups are not allowed")
            bad_verbs = [v for v in rule.get("verbs") or [] if v in g["forbidden_rule_verbs"]]
            bad_res = [r for r in rule.get("resources") or [] if r.split("/")[0] in g["forbidden_rule_resources"]]
            if bad_verbs:
                problems.append(f"rule {i}: verbs {bad_verbs} are not allowed")
            if bad_res:
                problems.append(f"rule {i}: resources {bad_res} are not allowed")
    if kind == "RoleBinding":
        ref = manifest.get("roleRef") or {}
        if ref.get("kind") != "Role":
            problems.append("a RoleBinding may only point to a namespaced Role, not a ClusterRole")
        for subject in manifest.get("subjects") or []:
            if subject.get("kind") != "ServiceAccount" or subject.get("namespace", namespace) != namespace:
                problems.append("RoleBinding subjects must be ServiceAccounts in the same namespace")
        if not manifest.get("subjects"):
            problems.append("a RoleBinding needs a subject")
    return problems


def _check_delete(op: dict[str, Any], live: dict[str, Any] | None, ops: list[dict[str, Any]],
                  config: dict[str, Any]) -> tuple[list[str], bool]:
    kind = str(op.get("kind", ""))
    if kind.lower().rstrip("s") in DESTRUCTIVE_KINDS:
        return [f"deleting a {kind} is never allowed"], True
    rule = (config["guard"]["deletable"] or {}).get(kind)
    if rule is None:
        return [f"the agent may not delete a {kind}"], False
    if live is None:
        return [f"{kind}/{op.get('name')} does not exist"], False
    ref = live.get("roleRef") or {}
    if ref.get("name") not in rule["broad_roles"]:
        return [f"only bindings to {rule['broad_roles']} may be removed"], False
    subjects = live.get("subjects") or []
    allowed_ns = config["cluster"]["namespaces"]
    if not subjects or any(s.get("kind") != "ServiceAccount" or s.get("namespace") not in allowed_ns
                           for s in subjects):
        return ["the binding has subjects outside the allowed namespaces"], False
    replaced = {
        (s.get("namespace") or o["manifest"]["metadata"]["namespace"], s.get("name"))
        for o in ops if o.get("op") == "create" and (o.get("manifest") or {}).get("kind") == "RoleBinding"
        for s in o["manifest"].get("subjects") or []
    }
    missing = [s["name"] for s in subjects if (s["namespace"], s["name"]) not in replaced]
    if missing:
        return [f"create a RoleBinding for {missing} in the same change before removing this one"], False
    return [], False


def check_change(ops: list[dict[str, Any]], live: dict[str, dict[str, Any] | None],
                 config: dict[str, Any]) -> Decision:
    """`live` maps "Kind/name" to the live object (or None) for every patch and delete in `ops`."""
    if not isinstance(ops, list) or not ops:
        return _refuse(["a change needs at least one operation"])
    problems: list[str] = []
    destructive = False
    for index, op in enumerate(ops):
        kind = op.get("op")
        label = f"op {index} ({kind})"
        if kind == "patch":
            found = _check_patch(op, live.get(f"{op.get('kind')}/{op.get('name')}"), config)
        elif kind == "create":
            found = _check_create(op, config)
        elif kind == "delete":
            found, was_destructive = _check_delete(
                op, live.get(f"{op.get('kind')}/{op.get('name')}"), ops, config
            )
            destructive = destructive or was_destructive
        else:
            found = [f"unknown operation {kind!r}; use patch, create or delete"]
        problems += [f"{label}: {p}" for p in found]
    if problems:
        return _refuse(problems, destructive=destructive)
    return Decision(True, "ok")
