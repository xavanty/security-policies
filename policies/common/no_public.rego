package org.common.no_public

import rego.v1

# METADATA
# title: Proibir acesso publico em recursos
# description: Nenhum recurso gerenciado pode ter campos de acesso publico habilitados
# scope: rule
# custom:
#   id: PUB-001
#   severity: critical
deny contains msg if {
	input.kind != ""
	input.spec.forProvider.publiclyAccessible == true
	msg := {
		"id": "PUB-001",
		"severity": "critical",
		"message": "Recurso com acesso publico habilitado",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.publiclyAccessible: false para remover acesso publico",
	}
}

# METADATA
# title: Proibir campo publicAccess em recursos
# description: Nenhum recurso gerenciado pode ter publicAccess habilitado
# scope: rule
# custom:
#   id: PUB-002
#   severity: critical
deny contains msg if {
	input.kind != ""
	input.spec.forProvider.publicAccess == true
	msg := {
		"id": "PUB-002",
		"severity": "critical",
		"message": "Recurso com campo publicAccess habilitado",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.publicAccess: false para remover acesso publico",
	}
}
