package org.common.required_tags

import rego.v1

# METADATA
# title: Recursos devem ter tags obrigatorias
# description: Todo recurso gerenciado pelo Crossplane deve conter as tags owner e cost-center
# scope: rule
# custom:
#   id: TAG-001
#   severity: high
deny contains msg if {
	input.kind != ""
	not input.metadata.labels.owner
	msg := {
		"id": "TAG-001",
		"severity": "high",
		"message": "Recurso sem tag obrigatoria 'owner'",
		"resource": input.metadata.name,
		"remediation": "Adicione a tag 'owner' em metadata.labels com o responsavel pelo recurso",
	}
}

# METADATA
# title: Recursos devem ter tag cost-center
# description: Todo recurso gerenciado pelo Crossplane deve conter a tag cost-center
# scope: rule
# custom:
#   id: TAG-002
#   severity: high
deny contains msg if {
	input.kind != ""
	not input.metadata.labels["cost-center"]
	msg := {
		"id": "TAG-002",
		"severity": "high",
		"message": "Recurso sem tag obrigatoria 'cost-center'",
		"resource": input.metadata.name,
		"remediation": "Adicione a tag 'cost-center' em metadata.labels com o centro de custo associado",
	}
}
