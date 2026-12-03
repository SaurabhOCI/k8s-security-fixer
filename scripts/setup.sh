#!/usr/bin/env bash
# Create the local kind cluster and deploy the demo app with its planted problems.
# Needs: Docker (Desktop or Colima) running, plus kind, kubectl, trivy and uv.
#   macOS:  brew install kind kubectl trivy uv
set -euo pipefail
cd "$(dirname "$0")/.."

for tool in docker kind kubectl trivy uv; do
  command -v "$tool" >/dev/null || { echo "missing: $tool"; exit 1; }
done
docker info >/dev/null 2>&1 || { echo "Docker is not running"; exit 1; }

if ! kind get clusters | grep -qx secfix; then
  kind create cluster --config cluster/kind.yaml --wait 120s
fi
kubectl config use-context kind-secfix >/dev/null
kubectl apply -f cluster/app/
for d in frontend backend cache; do
  kubectl -n shop rollout status deployment/$d --timeout=180s
done
kubectl -n shop rollout status daemonset/log-shipper --timeout=180s
kubectl -n shop get pods
uv sync
echo
echo "Cluster ready. Next: cp .env.example .env (add your keys), then:"
echo "  uv run python -m secfix preflight"
