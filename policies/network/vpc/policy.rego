package org.network.vpc

import rego.v1

# METADATA
# title: Proibir Subnet com mapPublicIpOnLaunch true
# description: Subnets nao devem lancar IPs publicos automaticamente
# scope: rule
# custom:
#   id: NET-001
#   severity: high
deny contains msg if {
	input.kind == "Subnet"
	input.spec.forProvider.mapPublicIpOnLaunch == true
	msg := {
		"id": "NET-001",
		"severity": "high",
		"message": "Subnet com mapPublicIpOnLaunch habilitado",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.mapPublicIpOnLaunch: false para evitar IPs publicos automaticos",
	}
}

# METADATA
# title: Proibir ingress 0.0.0.0/0 em portas SSH/RDP em SecurityGroups
# description: Security groups nao podem permitir trafego de 0.0.0.0/0 nas portas 22 ou 3389, exceto quando explicitamente opt-in via label public=true
# scope: rule
# custom:
#   id: NET-002
#   severity: critical
deny contains msg if {
	input.kind == "SecurityGroup"
	rule := input.spec.forProvider.ingress[_]
	cidr := rule.cidrBlocks[_]
	cidr == "0.0.0.0/0"
	port := rule.fromPort
	port == 22
	labels := object.get(input.metadata, "labels", {})
	object.get(labels, "public", "") != "true"
	msg := {
		"id": "NET-002",
		"severity": "critical",
		"message": "Security group permite ingress SSH (porta 22) de 0.0.0.0/0",
		"resource": input.metadata.name,
		"remediation": "Restrinja o CIDR de ingress para ranges internos (ex: 10.0.0.0/8) ou remova a regra de porta 22 aberta",
	}
}

deny contains msg if {
	input.kind == "SecurityGroup"
	rule := input.spec.forProvider.ingress[_]
	cidr := rule.cidrBlocks[_]
	cidr == "0.0.0.0/0"
	port := rule.fromPort
	port == 3389
	labels := object.get(input.metadata, "labels", {})
	object.get(labels, "public", "") != "true"
	msg := {
		"id": "NET-002",
		"severity": "critical",
		"message": "Security group permite ingress RDP (porta 3389) de 0.0.0.0/0",
		"resource": input.metadata.name,
		"remediation": "Restrinja o CIDR de ingress para ranges internos (ex: 10.0.0.0/8) ou remova a regra de porta 3389 aberta",
	}
}

# METADATA
# title: VPC deve ter DNS support e hostnames habilitados
# description: Toda VPC deve ter enableDnsSupport e enableDnsHostnames true
# scope: rule
# custom:
#   id: NET-003
#   severity: medium
deny contains msg if {
	input.kind == "VPC"
	not input.spec.forProvider.enableDnsSupport
	msg := {
		"id": "NET-003",
		"severity": "medium",
		"message": "VPC sem enableDnsSupport habilitado",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.enableDnsSupport: true na VPC",
	}
}

deny contains msg if {
	input.kind == "VPC"
	not input.spec.forProvider.enableDnsHostnames
	msg := {
		"id": "NET-003",
		"severity": "medium",
		"message": "VPC sem enableDnsHostnames habilitado",
		"resource": input.metadata.name,
		"remediation": "Defina spec.forProvider.enableDnsHostnames: true na VPC",
	}
}
