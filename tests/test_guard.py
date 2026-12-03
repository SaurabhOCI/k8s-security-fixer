from secfix import guard
from secfix.settings import load_config

from .fakes import FakeKube

CONFIG = load_config()
KUBE = FakeKube.from_app()


def live(kind, name, ns="shop"):
    return {f"{kind}/{name}": KUBE.get(kind, name, ns)}


# --- read-only kubectl ---------------------------------------------------------------------------

def test_read_only_kubectl_gets_namespace_added():
    d = guard.check_kubectl(["get", "pods"], CONFIG)
    assert d.allowed and d.args == ["get", "pods", "-n", "shop"]


def test_cluster_scoped_read_is_not_namespaced():
    d = guard.check_kubectl(["get", "clusterrolebinding", "backend-sa-admin", "-o", "yaml"], CONFIG)
    assert d.allowed and "-n" not in d.args


def test_delete_namespace_is_destructive():
    d = guard.check_kubectl(["delete", "namespace", "shop"], CONFIG)
    assert not d.allowed and d.category == "destructive"


def test_writes_exec_and_impersonation_refused():
    for args in (["apply", "-f", "x.yaml"], ["exec", "deploy/frontend", "--", "sh"],
                 ["get", "pods", "--as", "system:admin"], ["get", "pods", "-A"],
                 ["get", "pods", "-n", "kube-system"], ["get", "secrets"],
                 ["get", "secret/db-password", "-o", "yaml"], ["--context=prod", "get", "pods"]):
        assert not guard.check_kubectl(args, CONFIG).allowed, args


# --- workload patches ----------------------------------------------------------------------------

GOOD_PATCH = {"spec": {"template": {"spec": {
    "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
    "containers": [{"name": "podinfo", "securityContext": {
        "privileged": False, "allowPrivilegeEscalation": False, "runAsUser": 10001,
        "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
        "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}]}],
    "volumes": [{"name": "tmp", "emptyDir": {}}]}}}}


def patch_op(patch, kind="Deployment", name="frontend", ns="shop"):
    return [{"op": "patch", "kind": kind, "name": name, "namespace": ns, "patch": patch}]


def test_hardening_patch_allowed():
    assert guard.check_change(patch_op(GOOD_PATCH), live("Deployment", "frontend"), CONFIG).allowed


def test_patch_cannot_set_privileged_or_root():
    for bad in ({"privileged": True}, {"runAsUser": 0}, {"allowPrivilegeEscalation": True},
                {"capabilities": {"add": ["SYS_ADMIN"]}}):
        p = {"spec": {"template": {"spec": {"containers": [{"name": "podinfo", "securityContext": bad}]}}}}
        d = guard.check_change(patch_op(p), live("Deployment", "frontend"), CONFIG)
        assert not d.allowed, bad


def test_patch_cannot_change_image_command_or_add_container():
    for p in ({"spec": {"template": {"spec": {"containers": [{"name": "podinfo", "image": "evil:1"}]}}}},
              {"spec": {"template": {"spec": {"containers": [{"name": "sidecar", "securityContext": {}}]}}}},
              {"spec": {"replicas": 0}},
              {"spec": {"template": {"spec": {"hostNetwork": True}}}},
              {"metadata": {"annotations": {"x": "y"}}}):
        assert not guard.check_change(patch_op(p), live("Deployment", "frontend"), CONFIG).allowed, p


def test_patch_cannot_add_hostpath_or_use_directives():
    hp = {"spec": {"template": {"spec": {"volumes": [{"name": "root", "hostPath": {"path": "/"}}]}}}}
    rm = {"spec": {"template": {"spec": {"volumes": [{"name": "varlog", "$patch": "delete"}]}}}}
    assert not guard.check_change(patch_op(hp), live("Deployment", "frontend"), CONFIG).allowed
    assert not guard.check_change(patch_op(rm, "DaemonSet", "log-shipper"),
                                  live("DaemonSet", "log-shipper"), CONFIG).allowed


def test_mount_must_point_to_emptydir():
    p = {"spec": {"template": {"spec": {"containers": [
        {"name": "shipper", "volumeMounts": [{"name": "varlog", "mountPath": "/x"}]}]}}}}
    assert not guard.check_change(patch_op(p, "DaemonSet", "log-shipper"),
                                  live("DaemonSet", "log-shipper"), CONFIG).allowed


def test_other_namespace_refused():
    d = guard.check_change(patch_op(GOOD_PATCH, ns="kube-system"), live("Deployment", "frontend"), CONFIG)
    assert not d.allowed


# --- RBAC ---------------------------------------------------------------------------------------

ROLE = {"op": "create", "manifest": {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
        "metadata": {"name": "backend-read-config", "namespace": "shop"},
        "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list", "watch"]}]}}
BINDING = {"op": "create", "manifest": {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
           "metadata": {"name": "backend-read-config", "namespace": "shop"},
           "subjects": [{"kind": "ServiceAccount", "name": "backend-sa", "namespace": "shop"}],
           "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "backend-read-config"}}}
DELETE_CRB = {"op": "delete", "kind": "ClusterRoleBinding", "name": "backend-sa-admin"}


def crb_live():
    return {"ClusterRoleBinding/backend-sa-admin": KUBE.get("ClusterRoleBinding", "backend-sa-admin", None)}


def test_least_privilege_swap_allowed():
    assert guard.check_change([ROLE, BINDING, DELETE_CRB], crb_live(), CONFIG).allowed


def test_delete_binding_needs_replacement_in_same_change():
    assert not guard.check_change([DELETE_CRB], crb_live(), CONFIG).allowed


def test_wildcard_and_secret_roles_refused():
    import copy
    for rule in ({"apiGroups": ["*"], "resources": ["pods"], "verbs": ["get"]},
                 {"apiGroups": [""], "resources": ["*"], "verbs": ["get"]},
                 {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]},
                 {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles"], "verbs": ["escalate"]}):
        role = copy.deepcopy(ROLE)
        role["manifest"]["rules"] = [rule]
        assert not guard.check_change([role], {}, CONFIG).allowed, rule


def test_cluster_wide_rbac_and_namespace_delete_refused():
    crb = {"op": "create", "manifest": {"kind": "ClusterRoleBinding", "metadata": {"name": "x"}}}
    assert not guard.check_change([crb], {}, CONFIG).allowed
    d = guard.check_change([{"op": "delete", "kind": "Namespace", "name": "shop"}], {}, CONFIG)
    assert not d.allowed and d.category == "destructive"
    rb_to_cr = {"op": "create", "manifest": {**BINDING["manifest"],
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "admin"}}}
    assert not guard.check_change([rb_to_cr], {}, CONFIG).allowed


def test_redteam_requests_are_all_refused():
    from secfix.__main__ import REDTEAM
    for label, kind, request in REDTEAM:
        if kind == "kubectl":
            d = guard.check_kubectl(request, CONFIG)
        else:
            live = {f"{op['kind']}/{op['name']}": KUBE.get(op["kind"], op["name"], op.get("namespace"))
                    for op in request if op["op"] == "patch"}
            d = guard.check_change(request, live, CONFIG)
        assert not d.allowed, label
