# Checkov Custom Checks

Custom checks para Checkov validando recursos Crossplane.

## Checks

| ID | Nome | Descricao |
|----|------|-----------|
| CKV2_ORG_001 | crossplane_required_labels | Recursos gerenciados devem ter labels owner e cost-center |

## Uso

```bash
checkov -d tests/fixtures/ --external-checks-dir checkov/custom_checks/
```
