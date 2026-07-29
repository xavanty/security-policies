package org.common.encryption

import rego.v1

# METADATA
# title: Recursos de storage devem ter encryption habilitada
# description: RDSInstance, Bucket, e Instance/EBS devem ter encryption at rest configurada
# scope: rule
# custom:
#   id: COMMON-003
#   severity: critical
deny contains msg if {
	input.kind == "RDSInstance"
	not input.spec.forProvider.storageEncrypted
	msg := {
		"id": "COMMON-003",
		"severity": "critical",
		"message": "RDSInstance sem storageEncrypted=true",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.storageEncrypted: true",
	}
}

deny contains msg if {
	input.kind == "Bucket"
	not input.spec.forProvider.serverSideEncryptionConfiguration
	msg := {
		"id": "COMMON-003",
		"severity": "critical",
		"message": "Bucket sem serverSideEncryptionConfiguration",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.serverSideEncryptionConfiguration com sseAlgorithm adequado",
	}
}

deny contains msg if {
	input.kind == "Instance"
	block_device := input.spec.forProvider.blockDeviceMappings[_]
	ebs := object.get(block_device, "ebs", {})
	ebs_encrypted := object.get(ebs, "encrypted", null)
	ebs_encrypted != true
	msg := {
		"id": "COMMON-003",
		"severity": "critical",
		"message": "Instance com volume EBS sem encryption (encrypted ausente ou != true)",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.blockDeviceMappings[].ebs.encrypted: true",
	}
}
