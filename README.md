# Security Policies

OPA/Rego policies, Checkov custom checks, and Trivy configuration for validating Crossplane Compositions and XRDs before provisioning.

## Purpose

This repository contains security-as-code policies consumed by the **security-engine** (Go). Policies are bundled into an OCI artifact published to GHCR and evaluated via `conftest test` / `opa eval`.

## Conventions

### Package naming

- Format: `org.<domain>.<resource>`
- Common/shared policies: `org.common.<name>`
- Examples: `org.database.rds`, `org.storage.s3`, `org.network.vpc`

### Rule metadata

Every deny rule MUST have an OPA `# METADATA` annotation block:

```rego
# METADATA
# title: Short title
# description: What the rule checks
# severity: critical|high|medium|low
# custom:
#   id: XX-NNN
```

ID prefixes: `TAG`, `NAME`, `PUB`, `XRD`, `NET`, `DB`, `S3`, `EC2`.

### Violation messages

Messages MUST be objects (never bare strings) with keys:

```rego
msg := {
    "id": "XX-NNN",
    "severity": "critical",
    "message": "Portuguese description of the violation",
    "resource": input.metadata.name,
    "remediation": "Portuguese remediation guidance",
}
```

All `message` and `remediation` text in **pt-BR**.

### Tests

Every policy file has a matching `_test.rego` with:
- At least one pass case per deny rule
- At least one fail case per deny rule
- Inline fixture construction

## Local Testing

### Prerequisites

- [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa) >= 0.60
- [Regal](https://github.com/StyraInc/regal)
- [conftest](https://www.conftest.dev/)

### Commands

```bash
# Lint policies
regal lint policies/

# Run unit tests
opa test policies/ -v --explain fails

# Build bundle
opa build -b policies/ -o bundle.tar.gz

# Validate fixtures (valid must pass)
conftest test tests/fixtures/valid --policy policies/

# Validate fixtures (invalid must fail)
conftest test tests/fixtures/invalid --policy policies/
```

## CI/CD

- `test-policies.yml`: Runs on PR - lint, test, fixture validation.
- `release-bundle.yml`: Runs on tag `v*` - builds bundle, pushes OCI artifact to GHCR.

Replace `ORG` in workflows with your GitHub organization name.

## Bundle

Published as OCI artifact:

```
ghcr.io/org/security-policies:<version>
```

Pull with:

```bash
oras pull ghcr.io/org/security-policies:0.1.0
```

## Consumo via OPA Control Plane

O OPA Control Plane (OCP) lê este repositório diretamente via **git source**, eliminando a necessidade de publicar artefatos OCI para cada mudança de política.

### Como funciona

1. OCP configura este repo como `source` em `config.d/security.yaml`:
   ```yaml
   sources:
     security-policies:
       git:
          url: https://github.com/org/security-policies.git
         branch: main
       included_paths:
         - "policies/**"
   ```
2. OCP monitora o branch e reconstrói o bundle automaticamente em cada commit.
3. O **security-engine** consome o bundle via HTTP do endpoint OCP (`/v1/bundles/security-policies/download`).

### Promoção por branches

| Ambiente | Branch | Descrição |
|----------|--------|-----------|
| dev | `develop` | Políticas em desenvolvimento |
| staging | `release-candidate` | Políticas em validação |
| prod | `main` | Políticas aprovadas para produção |

Merge PRs através da cadeia de promoção. OCP reconstrói bundles automaticamente.

### Fallback OCI

O `release-bundle.yml` (CI que publica em GHCR) é mantido como **fallback** e para reprodução pinada em CI. Para uso diário, o caminho OCP é recomendado.
