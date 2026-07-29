package org.common.naming

import rego.v1

# METADATA
# title: Convencao de nomenclatura para recursos
# description: Nomes de recursos devem ser alfanumericos minusculos com hifens, entre 3 e 63 caracteres
# scope: rule
# custom:
#   id: NAME-001
#   severity: medium
deny contains msg if {
	input.kind != ""
	name := input.metadata.name
	not regex.match("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", name)
	msg := {
		"id": "NAME-001",
		"severity": "medium",
		"message": sprintf("Nome do recurso '%s' nao segue convencao: minusculas alfanumericas + hifens, 3-63 caracteres", [name]),
		"resource": name,
		"remediation": "Renomeie o recurso usando apenas letras minusculas, numeros e hifens, com comprimento entre 3 e 63 caracteres",
	}
}
