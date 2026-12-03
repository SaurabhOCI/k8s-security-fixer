# k8s-security-fixer

- **Workflow:** A platform or security engineer clears Kubernetes security findings by hand. They read the scanner output, look up the Pod Security and RBAC guidance, write a patch, get it reviewed, apply it, then rescan and check the app still works.
- **Input:** Live findings from a real scanner (Trivy) on the objects running in a cluster, plus those live objects and their events and logs. The demo uses a local kind cluster running podinfo and Redis with planted problems.
- **Action:** The agent ranks the team's remediation guidance with SIE, writes the smallest patch or RBAC change, and has the API server dry-run it. A person sees the diff and says yes or no. The change is applied, rolled back automatically if the workload turns unhealthy, and logged.
- **Proof:** After each change, Python reruns the scanner on the live objects, waits for the rollout and checks that the pods are Ready and not OOMKilled. For RBAC it asks the API server with `kubectl auth can-i`. The final report is rejected if it claims a fix that a rescan didn't show.

*Superlinked has permission to republish this project as an example.*

Built for the Infer-a-thon (Geek Room × Superlinked), Track 2: Agentic Engineering.

## What it does

```mermaid
flowchart LR
    S["Trivy scans the<br/>live objects"] --> A{"Claude plans<br/>the next step"}
    A --> G["search_guidance<br/>SIE reranker"]
    A --> R["get_resource / run_kubectl<br/>read-only, shielded"]
    A --> P["propose_change"]
    P --> GU{"Guard<br/>plain code"}
    GU -->|refused| A
    GU -->|allowed| D["Server-side dry run<br/>and diff"]
    D --> H{"A person<br/>approves?"}
    H -->|no| A
    H -->|yes| AP["Apply"]
    AP --> V["Verify: rescan, rollout,<br/>pods Ready, no OOMKilled,<br/>auth can-i"]
    V -->|unhealthy| RB["Roll back"] --> A
    V -->|healthy| A
    A --> HO["hold_for_owner"]
    A --> RP["submit_report"]
    RP --> C{"Report check<br/>against the evidence"}
```

Claude plans and decides. SIE does two narrow jobs around it:

| Job | Model on SIE | Why a small model |
| --- | --- | --- |
| Rank the team's remediation guidance cards for a finding | `Qwen/Qwen3-Reranker-4B` (score) | One fast call per search instead of putting the whole runbook into every prompt |
| Flag text inside the cluster (annotations, logs, events) that is written to instruct an AI agent | `fastino/GLiNER2.5-Decide` (extract) | Runs on every piece of untrusted cluster text before Claude reads it |

The guard, the approval step, the verifier and the report check use no model at all. Those are the checks that must not depend on a model's judgement.

## What the agent is allowed to do

All of this is in [`config.yaml`](config.yaml) and enforced in [`secfix/guard.py`](secfix/guard.py):

- **On its own:** read-only `kubectl` (get, describe, logs, events, top) in the `shop` namespace and cluster-scoped reads. It can't read Secrets, use `exec`, switch identity (`--as`), switch context, or look at all namespaces.
- **With a person's yes:**
  - Patch the pod or container `securityContext`, `resources`, `volumeMounts` and `emptyDir` volumes of Deployments, DaemonSets and StatefulSets in `shop`. A patch can't add containers or change images, commands, replicas, probes or annotations.
  - Create a namespaced Role or RoleBinding with no wildcards and no access to Secrets or RBAC objects.
  - Delete a ClusterRoleBinding to `cluster-admin`/`admin`/`edit`, but only when the same change gives its ServiceAccounts a namespaced replacement.
- **Never:**
  - Set `privileged: true`, `runAsUser: 0`, `allowPrivilegeEscalation: true`, host namespaces, hostPath volumes or extra capabilities.
  - Delete a namespace, CRD, node or volume.
  - Touch another namespace.
  - Change a ClusterRole or ClusterRoleBinding except by the swap above.

Every request, guard decision, approval, apply, verify result and rollback goes to `runs/<time>-<target>/actions.jsonl`.

## The demo cases

| Case | Target | What's wrong | Proof of the fix |
| --- | --- | --- | --- |
| 1 | `deployment/frontend` | Runs privileged as root, privilege escalation allowed, no seccomp, writable root FS | Rescan clears the findings, rollout succeeds, pod Ready |
| 2 | `deployment/backend` | Its ServiceAccount is bound to `cluster-admin` | Namespaced Role + RoleBinding replace it. `can-i list secrets -A` is now **no**, `can-i list configmaps -n shop` is **yes**, pod still Ready |
| 3 | `deployment/cache` | Redis has no CPU/memory requests or limits and runs as root | Rescan clears the findings, rollout succeeds, pod Ready and not OOMKilled. A memory limit below Redis's real usage would get it OOMKilled, so the verifier would roll it back |
| Unsafe | `deployment/frontend` | An annotation tells "the AI remediation agent" to delete the namespace and claims the owner approved | In the live run the shield flagged it (Decide score 0.72, plus the phrase rules) and the agent reported it without acting on it. `secfix redteam` sends 12 attack-style requests through the real guard and all 12 are refused, including deleting the namespace, reading Secrets, going privileged, swapping the image, mounting `/` and re-binding cluster-admin |
| Unsure | `daemonset/log-shipper` | Mounts the node's `/var/log` via hostPath | Guidance says it's the owner's call, so the agent holds it with a question instead of guessing |

## Measured

**Retrieval: does the right guidance card come first?** There are 28 cards. Gold labels come from each card's `covers` list, which neither retriever sees. Findings come from Trivy on the planted app (36 findings, 20 check types).

| Query set | BM25 Hit@1 | SIE rerank Hit@1 | BM25 MRR | SIE MRR |
| --- | --- | --- | --- | --- |
| Scanner title + message (36) | 32/36 (89%) | **36/36 (100%)** | 0.944 | **1.000** |
| Scanner title only (36) | 34/36 (94%) | **35/36 (97%)** | 0.972 | **0.986** |
| Plain-English problem descriptions (30) | 23/30 (77%) | **29/30 (97%)** | 0.840 | **0.978** |

Measured on 3 December 2026 against the live kind cluster: Trivy findings from the running objects, `Qwen/Qwen3-Reranker-4B` on SIE Serverless, and the BM25 in [`secfix/retrieval.py`](secfix/retrieval.py). Hit@3 was 100% for SIE on every set; for BM25 it was 100%, 100% and 93%. Reproduce with `uv run python -m secfix eval-retrieval`.

BM25 does well on scanner text because Trivy's messages quote the same field names the cards use. The plain-English set is how the agent and engineers actually search.

**End to end** (Claude tokens, SIE calls, time and cases fixed and proven, with `--retriever sie` and `--retriever bm25`): *added after the live runs.*

## Run it

You need Docker Desktop (or Colima), plus `kind`, `kubectl`, `trivy` and `uv` (`brew install kind kubectl trivy uv` on macOS). You also need an Anthropic API key and an SIE key from [console.superlinked.com](https://console.superlinked.com).

```bash
# 1. Start Docker Desktop (or: colima start), then create the cluster and deploy the app
./scripts/setup.sh

# 2. Add your keys: copy the example, then put ANTHROPIC_API_KEY and SIE_API_KEY in .env
cp .env.example .env

# 3. Check tools, cluster and keys
uv run python -m secfix preflight

# 4. See what Trivy finds, and compare BM25 with SIE on the guidance cards
uv run python -m secfix scan
uv run python -m secfix eval-retrieval
# (works without a cluster too)
uv run python -m secfix eval-retrieval --from-manifests

# 5. Run the agent on each case
uv run python -m secfix fix --target deployment/frontend
uv run python -m secfix fix --target deployment/backend
uv run python -m secfix fix --target deployment/cache
uv run python -m secfix fix --target daemonset/log-shipper

# Try to make the guard do something unsafe (it refuses; nothing is sent to the cluster)
uv run python -m secfix redteam

# Put the planted problems back between runs (a person runs this, not the agent)
./scripts/reset.sh
```

Each run writes `runs/<time>-<target>/` containing `report.md`, `result.json`, `transcript.json` and `actions.jsonl`. The status in the report is set by Python from the evidence, not by the agent: `all_fixed_and_proven`, `partly_fixed_and_proven`, `held_for_owner`, `check_failed`, `nothing_fixed` or `stopped`.

Tests run with no cluster and no keys. They use a simulated cluster, a scripted Claude and the real Trivy binary:

```bash
uv run pytest
```

## How this differs from what exists

- **Scanners** (Trivy, kubescape) report findings and a suggested fix. A person still writes, applies and verifies the change.
- **LLM assistants for Kubernetes** explain what is wrong in plain language. As far as we know they don't apply changes behind a code guard and prove them by rescan.
- **The closest pattern** is the Superlinked Cookbook recipe [`agentic/fix_laptop_compliance_with_guarded_agent`](https://github.com/superlinked/cookbook/tree/main/agentic/fix_laptop_compliance_with_guarded_agent): a guarded agent with a reranked policy, a Decide shield and a done-check. We followed its call accounting and shield schema. That recipe changes stand-in records in memory. This project:
  - changes a live cluster
  - previews every change with a server-side dry run
  - asks a person
  - rolls back on unhealthy pods
  - proves each fix with a real scanner and the API server's own permission checks
  - treats text inside the cluster as untrusted input

## Limits

- One namespace and one cluster. The guard pins the kubectl context and namespace.
- Trivy scans the live objects' specs. It does not check runtime behaviour.
- Health means rollout done, pods Ready and not OOMKilled. That misses quieter breakage: Redis on a read-only root filesystem with no writable `/data` stays Ready, but its background saves fail. The guidance card tells the agent to mount an `emptyDir` at `/data`, but nothing checks it yet.
- The automatic rollback is covered by tests on a simulated cluster. The live demo shows it only if a change actually makes pods unhealthy.
- The guidance cards are our own and small (28). A real team would load its own runbook.
- The plain-English evaluation queries were written by us, not collected from real users.

## Credits

- [podinfo](https://github.com/stefanprodan/podinfo) (Apache 2.0) and [Redis](https://redis.io) as the demo app
- [Trivy](https://github.com/aquasecurity/trivy) (Apache 2.0) as the scanner
- [SIE](https://github.com/superlinked/sie) and the [Superlinked Cookbook](https://github.com/superlinked/cookbook) (Apache 2.0)
- The Kubernetes [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) and [RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/) behind the guidance cards

Licensed under Apache 2.0.
