# Offline (air-gapped) install

Nothing in the gateway calls the internet at runtime: no model download, no
telemetry, no licence server. Connectors (Okta, SIEM, anchors, payments) only
call hosts you configure and allow.

## 1. On a connected machine

```bash
git clone <repo> && cd agentguard
docker build -t marshalix:0.1.0 .
docker save marshalix:0.1.0 | gzip > marshalix-0.1.0.tar.gz
tools/make_sbom.sh sbom.cdx.json            # CycloneDX SBOM of the runtime dependencies
helm package deploy/helm/marshalix          # marshalix-0.1.0.tgz
sha256sum marshalix-0.1.0.tar.gz marshalix-0.1.0.tgz sbom.cdx.json > SHA256SUMS
```

For a signed release use the image built by `.github/workflows/release.yml`
and verify it before export:

```bash
cosign verify ghcr.io/<owner>/marshalix@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/<owner>/agentguard/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## 2. Inside the closed network

```bash
sha256sum -c SHA256SUMS
docker load < marshalix-0.1.0.tar.gz
docker tag marshalix:0.1.0 registry.internal/marshalix:0.1.0 && docker push registry.internal/marshalix:0.1.0
kubectl create secret generic marshalix-secrets \
  --from-literal=MARSHALIX_SIGNING_KEY="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" \
  --from-literal=MARSHALIX_ED25519_PRIVATE_KEY="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" \
  --from-literal=MARSHALIX_COLLECTOR_KEY="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" \
  --from-literal=MARSHALIX_API_KEYS="<operator keys>" --from-literal=MARSHALIX_APPROVER_KEYS="<approver keys>"
helm install marshalix marshalix-0.1.0.tgz --set image.registry=registry.internal \
  --set image.repository=marshalix --set image.tag=0.1.0 --set env.MARSHALIX_DRY_RUN=false
```

Without Kubernetes: `docker run -d -p 8000:8000 -v marshalix-data:/data --env-file .env registry.internal/marshalix:0.1.0`.

The detector model (`marshalix/detectors/model_v1.json.gz`) ships inside the
image. A larger local model (`TransformersDetector`) needs its files copied in
and is enabled in code (`default_detectors(model_dir=...)`); the runtime
gateway does not load it from an environment variable yet.

## 3. Check

```bash
curl -s localhost:8000/api/health
python -m marshalix.vault.verify_offline --help   # offline signature and chain check
```

Checked in the build sandbox on 2026-12-30: image build, non-root run with a
read-only root filesystem, health check, `helm lint` and `helm template`,
cosign sign and verify with a local key and registry. Not checked there:
keyless signing (needs GitHub OIDC) and a real Kubernetes cluster.
