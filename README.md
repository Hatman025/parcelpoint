ParcelPoint
A small parcel-tracking API with a DevSecOps pipeline built around it. Staff create shipments and add tracking events; customers track a parcel with its code. Security runs at every step, not just at the end.

Code → GitHub → GitHub Actions
  TruffleHog · pytest · Semgrep · OSV-Scanner · Checkov
        ↓ all pass
Docker build → Syft SBOM → Grype scan
        ↓ main branch, "production" environment
AWS ECR → AWS Lambda (function URL) → live smoke test
  (Terraform, GitHub OIDC, KMS, DynamoDB, no stored AWS keys)
Any HIGH or CRITICAL finding fails the build and blocks the deploy.

Folder / file	What is in it
app/	FastAPI app, 42 tests, hash-locked dependencies, hardened Dockerfile
.github/workflows/pipeline.yml	the security pipeline (6 jobs)
.github/dependabot.yml	weekly update PRs for Python, Docker, Actions, Terraform
.semgrep/	project-specific SAST rules
infra/	Terraform: ECR, Lambda + URL, DynamoDB, KMS, SSM, GitHub OIDC role
osv-scanner.toml, .grype.yaml	documented scanner exceptions (empty to start)
GUIDE.md	step-by-step build guide, day plan and demo script
Run locally
cd app
python3 -m venv .venv && source .venv/bin/activate
pip install --require-hashes -r requirements.txt
pip install -r requirements-dev.txt
pytest -q --cov=src
API_KEY=dev-only-key uvicorn src.app:app --port 8080
