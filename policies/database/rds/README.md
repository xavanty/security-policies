# Database / RDS Policies

Politicas de seguranca para instancias RDS provisionadas via Crossplane.

## Regras

| ID | Severidade | Descricao |
|----|------------|-----------|
| DB-001 | critical | RDS deve ter encryption at rest habilitado (storageEncrypted=true) |
| DB-002 | critical | RDS nao pode ser publicamente acessivel |
| DB-003 | critical | RDS de producao deve ter deletion protection |
| DB-004 | high | RDS deve usar engine version >= 13 |
| DB-005 | high | RDS deve ter backup retention >= 7 dias |

## Testes

```bash
opa test policies/database/rds/ -v
```
