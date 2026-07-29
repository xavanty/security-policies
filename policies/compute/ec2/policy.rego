package org.compute.ec2

import rego.v1

default allowed_instance_types := ["t3.*", "m6i.*", "c6i.*"]

allowed_instance_types := types if {
	types := data.custom.allowed_instance_types
}

instance_type_allowed(instance_type) if {
	glob.match(allowed_instance_types[_], [], instance_type)
}

# METADATA
# title: EC2 deve usar tipo de instancia na lista permitida
# description: Instancias EC2 devem usar tipos aprovados (t3.*, m6i.*, c6i.* por padrao)
# scope: rule
# custom:
#   id: EC2-001
#   severity: medium
deny contains msg if {
	input.kind == "Instance"
	instance_type := input.spec.forProvider.instanceType
	not instance_type_allowed(instance_type)
	msg := {
		"id": "EC2-001",
		"severity": "medium",
		"message": sprintf("Tipo de instancia '%s' nao esta na lista permitida", [instance_type]),
		"resource": input.metadata.name,
		"remediation": "Use um tipo de instancia permitido: t3.*, m6i.*, c6i.* (ou configure data.custom.allowed_instance_types)",
	}
}

# METADATA
# title: EC2 deve ter monitoring habilitado
# description: Instancias EC2 devem ter monitoramento detalhado ativado
# scope: rule
# custom:
#   id: EC2-002
#   severity: high
deny contains msg if {
	input.kind == "Instance"
	not input.spec.forProvider.monitoring
	msg := {
		"id": "EC2-002",
		"severity": "high",
		"message": "Instancia EC2 sem monitoring habilitado",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.monitoring: true para habilitar monitoramento detalhado",
	}
}

# METADATA
# title: EC2 deve ter EBS encryption habilitado
# description: Volumes EBS anexados a instancias EC2 devem ser criptografados
# scope: rule
# custom:
#   id: EC2-003
#   severity: critical
deny contains msg if {
	input.kind == "Instance"
	block_device := input.spec.forProvider.blockDeviceMappings[_]
	ebs := object.get(block_device, "ebs", {})
	ebs_encrypted := object.get(ebs, "encrypted", null)
	ebs_encrypted == false
	msg := {
		"id": "EC2-003",
		"severity": "critical",
		"message": "Instancia EC2 com volume EBS explicitamente nao criptografado (encrypted: false)",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.blockDeviceMappings[].ebs.encrypted: true",
	}
}

deny contains msg if {
	input.kind == "Instance"
	block_device := input.spec.forProvider.blockDeviceMappings[_]
	ebs := object.get(block_device, "ebs", {})
	ebs_encrypted := object.get(ebs, "encrypted", null)
	ebs_encrypted == null
	msg := {
		"id": "EC2-003",
		"severity": "critical",
		"message": "Instancia EC2 com volume EBS sem configuracao de encryption (campo ausente)",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.blockDeviceMappings[].ebs.encrypted: true",
	}
}

# METADATA
# title: EC2 deve usar IMDSv2
# description: Instancias EC2 devem exigir IMDSv2 com httpTokens=required
# scope: rule
# custom:
#   id: EC2-004
#   severity: critical
deny contains msg if {
	input.kind == "Instance"
	not input.spec.forProvider.metadataOptions.httpTokens == "required"
	msg := {
		"id": "EC2-004",
		"severity": "critical",
		"message": "Instancia EC2 sem IMDSv2 obrigatorio (httpTokens != required)",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.metadataOptions.httpTokens: 'required' para forcar IMDSv2",
	}
}
