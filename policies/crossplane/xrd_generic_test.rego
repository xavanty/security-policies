package org.crossplane.xrd_generic

import rego.v1

test_xrd_pass_valid if {
	manifest := {
		"kind": "CompositeResourceDefinition",
		"metadata": {
			"name": "xpostgreses.db.example.org",
			"labels": {
				"owner": "team-platform",
				"cost-center": "cc-infra",
			},
		},
		"spec": {
			"names": {
				"kind": "XPostgres",
				"plural": "xpostgreses",
				"singular": "xpostgres",
				"listKind": "XPostgresList",
			},
			"versions": [
				{
					"name": "v1alpha1",
					"served": true,
					"referenceable": true,
					"schema": {
						"openAPIV3Schema": {
							"type": "object",
						},
					},
				},
			],
		},
	}
	count(deny) == 0 with input as manifest
}

test_xrd_fail_no_owner if {
	manifest := {
		"kind": "CompositeResourceDefinition",
		"metadata": {
			"name": "xpostgreses.db.example.org",
			"labels": {
				"cost-center": "cc-infra",
			},
		},
		"spec": {
			"names": {
				"kind": "XPostgres",
				"plural": "xpostgreses",
			},
			"versions": [
				{
					"name": "v1alpha1",
					"served": true,
					"schema": {
						"openAPIV3Schema": {
							"type": "object",
						},
					},
				},
			],
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "XRD-001"
}

test_xrd_fail_no_names if {
	manifest := {
		"kind": "CompositeResourceDefinition",
		"metadata": {
			"name": "xpostgreses.db.example.org",
			"labels": {
				"owner": "team-platform",
				"cost-center": "cc-infra",
			},
		},
		"spec": {
			"versions": [
				{
					"name": "v1alpha1",
					"served": true,
					"schema": {
						"openAPIV3Schema": {
							"type": "object",
						},
					},
				},
			],
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "XRD-003"
}

test_xrd_fail_version_no_schema if {
	manifest := {
		"kind": "CompositeResourceDefinition",
		"metadata": {
			"name": "xpostgreses.db.example.org",
			"labels": {
				"owner": "team-platform",
				"cost-center": "cc-infra",
			},
		},
		"spec": {
			"names": {
				"kind": "XPostgres",
				"plural": "xpostgreses",
			},
			"versions": [
				{
					"name": "v1alpha1",
					"served": true,
				},
			],
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "XRD-004"
}
