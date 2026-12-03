#!/usr/bin/env bash
# Put the planted problems back between demo runs. A person runs this, not the agent.
set -euo pipefail
cd "$(dirname "$0")/.."
kubectl config use-context kind-secfix >/dev/null
kubectl delete namespace shop --wait=true --ignore-not-found
kubectl delete clusterrolebinding backend-sa-admin --ignore-not-found
kubectl apply -f cluster/app/
for d in frontend backend cache; do
  kubectl -n shop rollout status deployment/$d --timeout=180s
done
kubectl -n shop rollout status daemonset/log-shipper --timeout=180s
echo "Demo app reset with its planted problems."
