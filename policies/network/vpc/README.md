# Network / VPC Policies

Politicas de seguranca para recursos de rede (VPC, Subnet, Security Groups).

## Regras

| ID | Severidade | Descricao |
|----|------------|-----------|
| NET-001 | high | Proibir Subnet com mapPublicIpOnLaunch true |
| NET-002 | critical | Proibir ingress 0.0.0.0/0 em portas SSH/RDP em SecurityGroups nao publicos |
| NET-003 | medium | VPC deve ter DNS support e hostnames habilitados |

## Testes

```bash
opa test policies/network/vpc/ -v
```
