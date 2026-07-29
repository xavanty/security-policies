package org.storage.s3

import rego.v1

# METADATA
# title: S3 Bucket deve ter versionamento habilitado
# description: Todo bucket S3 deve ter versionamento ativado para protecao contra exclusao acidental
# scope: rule
# custom:
#   id: S3-001
#   severity: high
deny contains msg if {
	input.kind == "Bucket"
	not input.spec.forProvider.versioning
	msg := {
		"id": "S3-001",
		"severity": "high",
		"message": "Bucket S3 sem versionamento habilitado",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.versioning: true na Composition do Bucket",
	}
}

# METADATA
# title: S3 Bucket deve ter criptografia habilitada
# description: Todo bucket S3 deve ter server-side encryption configurado
# scope: rule
# custom:
#   id: S3-002
#   severity: critical
deny contains msg if {
	input.kind == "Bucket"
	not input.spec.forProvider.serverSideEncryptionConfiguration
	msg := {
		"id": "S3-002",
		"severity": "critical",
		"message": "Bucket S3 sem configuracao de server-side encryption",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.serverSideEncryptionConfiguration com sseAlgorithm adequado",
	}
}

deny contains msg if {
	input.kind == "Bucket"
	rule := input.spec.forProvider.serverSideEncryptionConfiguration.rules[_]
	not rule.applyServerSideEncryptionByDefault.sseAlgorithm
	msg := {
		"id": "S3-002",
		"severity": "critical",
		"message": "Bucket S3 sem sseAlgorithm definido na configuracao de encryption",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.serverSideEncryptionConfiguration.rules[].applyServerSideEncryptionByDefault.sseAlgorithm com 'aws:kms' ou 'AES256'",
	}
}

# METADATA
# title: S3 Bucket nao pode ter ACL publica
# description: Buckets S3 nao podem ter ACL public-read ou public-read-write
# scope: rule
# custom:
#   id: S3-003
#   severity: critical
deny contains msg if {
	input.kind == "Bucket"
	acl := input.spec.forProvider.acl
	acl == "public-read"
	msg := {
		"id": "S3-003",
		"severity": "critical",
		"message": "Bucket S3 com ACL publica 'public-read'",
		"resource": input.metadata.name,
		"remediation": "Remova a ACL publica e use spec.forProvider.acl: 'private'",
	}
}

deny contains msg if {
	input.kind == "Bucket"
	acl := input.spec.forProvider.acl
	acl == "public-read-write"
	msg := {
		"id": "S3-003",
		"severity": "critical",
		"message": "Bucket S3 com ACL publica 'public-read-write'",
		"resource": input.metadata.name,
		"remediation": "Remova a ACL publica e use spec.forProvider.acl: 'private'",
	}
}

# METADATA
# title: S3 Bucket deve bloquear politicas publicas
# description: Todo bucket S3 deve ter blockPublicPolicy habilitado
# scope: rule
# custom:
#   id: S3-004
#   severity: high
deny contains msg if {
	input.kind == "Bucket"
	not input.spec.forProvider.publicAccessBlockConfiguration.blockPublicPolicy
	msg := {
		"id": "S3-004",
		"severity": "high",
		"message": "Bucket S3 sem blockPublicPolicy habilitado",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.publicAccessBlockConfiguration.blockPublicPolicy: true",
	}
}
