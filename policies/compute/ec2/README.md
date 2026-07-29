# Compute / EC2 Policies

Politicas de seguranca para instancias EC2 provisionadas via Crossplane.

## Regras

| ID | Severidade | Descricao |
|----|------------|-----------|
| EC2-001 | medium | EC2 deve usar tipo de instancia na lista permitida (t3.*, m6i.*, c6i.*) |
| EC2-002 | high | EC2 deve ter monitoring habilitado |
| EC2-003 | critical | EC2 deve ter EBS encryption habilitado |
| EC2-004 | critical | EC2 deve usar IMDSv2 (httpTokens=required) |

## Lista de tipos permitidos

Por padrao: `t3.*`, `m6i.*`, `c6i.*`

Para customizar, defina `data.custom.allowed_instance_types` no bundle.

## Testes

```bash
opa test policies/compute/ec2/ -v
```
