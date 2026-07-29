package org.common.required_tags

import rego.v1

test_required_tags_pass if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "my-db",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-1234",
			},
		},
	}
	count(deny) == 0 with input as manifest
}

test_required_tags_fail_no_owner if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "my-db",
			"labels": {
				"cost-center": "cc-1234",
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "TAG-001"
}

test_required_tags_fail_no_cost_center if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "my-db",
			"labels": {
				"owner": "team-backend",
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "TAG-002"
}

test_required_tags_fail_both_missing if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "my-db",
			"labels": {},
		},
	}
	count(deny) == 2 with input as manifest
}
