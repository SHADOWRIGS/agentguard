# Offline (air-gapped) install

Nothing in the gateway calls the internet at runtime: no model download, no
telemetry, no licence server. Connectors (Okta, SIEM, anchors, payments) only
call hosts you configure and allow.

## 1. On a connected machine

```bash
git clone <repo> marshall-x && cd marshall-x
docker build -t marshall-x:0.1.0 .
docker save marshall-x:0.1.0 | gzip > marshall-x-0.1.0.tar.gz
tools/make_sbom.sh sbom.cdx.json            # CycloneDX SBOM of the runtime dependencies
helm package deploy/helm/marshall-x          # marshall-x-0.1.0.tgz
sha256sum marshall-x-0.1.0.tar.gz marshall-x-0.1.0.tgz sbom.cdx.json > SHA256SUMS
```

For a signed release use the image built by `.github/workflows/release.yml`
and verify it before export:

```bash
cosign verify ghcr.io/<owner>/marshall-x@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/<owner>/<repo>/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## 2. Inside the closed network

```bash
sha256sum -c SHA256SUMS
docker load < marshall-x-0.1.0.tar.gz
docker tag marshall-x:0.1.0 registry.internal/marshall-x:0.1.0 && docker push registry.internal/marshall-x:0.1.0
kubectl create secret generic marshall-x-secrets \
  --from-literal=MARSHALL_X_SIGNING_KEY="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" \
  --from-literal=MARSHALL_X_ED25519_PRIVATE_KEY="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" \
  --from-literal=MARSHALL_X_COLLECTOR_KEY="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" \
  --from-literal=MARSHALL_X_API_KEYS="<operator keys>" --from-literal=MARSHALL_X_APPROVER_KEYS="<approver keys>"
helm install marshall-x marshall-x-0.1.0.tgz --set image.registry=registry.internal \
  --set image.repository=marshall-x --set image.tag=0.1.0 --set env.MARSHALL_X_DRY_RUN=false
```

Without Kubernetes: `docker run -d -p 8000:8000 -v marshall-x-data:/data --env-file .env registry.internal/marshall-x:0.1.0`.

The detector model (`marshall_x/detectors/model_v1.json.gz`) ships inside the
image. A larger local model (`TransformersDetector`) needs its files copied in
and is enabled in code (`default_detectors(model_dir=...)`); the runtime
gateway does not load it from an environment variable yet.

## 3. Check

```bash
curl -s localhost:8000/api/health
python -m marshall_x.vault.verify_offline --help   # offline signature and chain check
```

Checked in the build sandbox on 2026-12-30: image build, non-root run with a
read-only root filesystem, health check, `helm lint` and `helm template`,
cosign sign and verify with a local key and registry. Not checked there:
keyless signing (needs GitHub OIDC) and a real Kubernetes cluster.
