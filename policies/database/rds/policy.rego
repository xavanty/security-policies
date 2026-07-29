package org.database.rds

import rego.v1

# METADATA
# title: RDS deve ter encryption at rest habilitado
# description: Todo banco RDS provisionado via Crossplane deve ter storageEncrypted=true
# scope: rule
# custom:
#   id: DB-001
#   severity: critical
deny contains msg if {
	input.kind == "RDSInstance"
	not input.spec.forProvider.storageEncrypted
	msg := {
		"id": "DB-001",
		"severity": "critical",
		"message": "RDSInstance sem storageEncrypted=true",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.storageEncrypted: true na Composition",
	}
}

# METADATA
# title: RDS nao pode ser publicamente acessivel
# description: Instancias RDS nao devem expor acesso publico
# scope: rule
# custom:
#   id: DB-002
#   severity: critical
deny contains msg if {
	input.kind == "RDSInstance"
	input.spec.forProvider.publiclyAccessible == true
	msg := {
		"id": "DB-002",
		"severity": "critical",
		"message": "RDSInstance nao pode ser publicamente acessivel",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.publiclyAccessible: false",
	}
}

# METADATA
# title: RDS de producao deve ter deletion protection
# description: Instancias RDS com label env=prod devem ter deletionProtection habilitado
# scope: rule
# custom:
#   id: DB-003
#   severity: critical
deny contains msg if {
	input.kind == "RDSInstance"
	input.metadata.labels.env == "prod"
	not object.get(input.spec.forProvider, "deletionProtection", false)
	msg := {
		"id": "DB-003",
		"severity": "critical",
		"message": "RDSInstance de producao sem deletion protection",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.deletionProtection: true para instancias de producao",
	}
}

# METADATA
# title: RDS deve usar engine version >= 13
# description: Versoes do motor de banco abaixo de 13 nao sao permitidas por riscos de seguranca
# scope: rule
# custom:
#   id: DB-004
#   severity: high
deny contains msg if {
	input.kind == "RDSInstance"
	engine_version := input.spec.forProvider.engineVersion
	is_number(engine_version)
	engine_version < 13
	msg := {
		"id": "DB-004",
		"severity": "high",
		"message": sprintf("RDSInstance com engine version %v abaixo do minimo permitido (13)", [engine_version]),
		"resource": input.metadata.name,
		"remediation": "Atualize spec.forProvider.engineVersion para 13 ou superior",
	}
}

deny contains msg if {
	input.kind == "RDSInstance"
	engine_version := input.spec.forProvider.engineVersion
	is_string(engine_version)
	version_parts := split(engine_version, ".")
	major := to_number(version_parts[0])
	major < 13
	msg := {
		"id": "DB-004",
		"severity": "high",
		"message": sprintf("RDSInstance com engine version '%s' abaixo do minimo permitido (13)", [engine_version]),
		"resource": input.metadata.name,
		"remediation": "Atualize spec.forProvider.engineVersion para 13 ou superior",
	}
}

# METADATA
# title: RDS deve ter backup retention >= 7 dias
# description: Todo RDSInstance deve reter backups por no minimo 7 dias para recuperacao de desastres
# scope: rule
# custom:
#   id: DB-005
#   severity: high
deny contains msg if {
	input.kind == "RDSInstance"
	retention := input.spec.forProvider.backupRetentionPeriod
	retention < 7
	msg := {
		"id": "DB-005",
		"severity": "high",
		"message": sprintf("RDSInstance com backupRetentionPeriod %d dias, minimo e 7", [retention]),
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.backupRetentionPeriod com valor >= 7",
	}
}
