# Storage / S3 Policies

Politicas de seguranca para buckets S3 provisionados via Crossplane.

## Regras

| ID | Severidade | Descricao |
|----|------------|-----------|
| S3-001 | high | S3 Bucket deve ter versionamento habilitado |
| S3-002 | critical | S3 Bucket deve ter criptografia server-side configurada (sseAlgorithm) |
| S3-003 | critical | S3 Bucket nao pode ter ACL publica (public-read / public-read-write) |
| S3-004 | high | S3 Bucket deve ter blockPublicPolicy habilitado |

## Testes

```bash
opa test policies/storage/s3/ -v
```
