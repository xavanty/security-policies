package org.crossplane.xrd_generic

import rego.v1

# METADATA
# title: XRD deve ter tag owner
# description: XRDs devem ter a tag owner em metadata.labels
# scope: rule
# custom:
#   id: XRD-001
#   severity: high
deny contains msg if {
	input.kind == "CompositeResourceDefinition"
	not input.metadata.labels.owner
	msg := {
		"id": "XRD-001",
		"severity": "high",
		"message": "XRD sem tag obrigatoria 'owner'",
		"resource": input.metadata.name,
		"remediation": "Adicione a tag 'owner' em metadata.labels do XRD",
	}
}

# METADATA
# title: XRD deve ter tag cost-center
# description: XRDs devem ter a tag cost-center em metadata.labels
# scope: rule
# custom:
#   id: XRD-002
#   severity: high
deny contains msg if {
	input.kind == "CompositeResourceDefinition"
	not input.metadata.labels["cost-center"]
	msg := {
		"id": "XRD-002",
		"severity": "high",
		"message": "XRD sem tag obrigatoria 'cost-center'",
		"resource": input.metadata.name,
		"remediation": "Adicione a tag 'cost-center' em metadata.labels do XRD",
	}
}

# METADATA
# title: XRD deve ter spec.names
# description: XRDs devem ter spec.names definido com kind, plural, singular e listKind
# scope: rule
# custom:
#   id: XRD-003
#   severity: high
deny contains msg if {
	input.kind == "CompositeResourceDefinition"
	not input.spec.names
	msg := {
		"id": "XRD-003",
		"severity": "high",
		"message": "XRD sem spec.names definido",
		"resource": input.metadata.name,
		"remediation": "Defina spec.names com kind, plural, singular e listKind no XRD",
	}
}

# METADATA
# title: XRD versions devem ter schema
# description: Cada versao em spec.versions deve ter schema definido
# scope: rule
# custom:
#   id: XRD-004
#   severity: high
deny contains msg if {
	input.kind == "CompositeResourceDefinition"
	version := input.spec.versions[_]
	not version.schema
	msg := {
		"id": "XRD-004",
		"severity": "high",
		"message": sprintf("Versao '%s' do XRD sem schema definido", [version.name]),
		"resource": input.metadata.name,
		"remediation": "Adicione schema.openAPIV3Schema para cada versao em spec.versions",
	}
}
