package org.common.no_public

import rego.v1

test_no_public_pass_private if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "my-private-db",
		},
		"spec": {
			"forProvider": {
				"publiclyAccessible": false,
			},
		},
	}
	count(deny) == 0 with input as manifest
}

test_no_public_pass_no_field if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "my-db",
		},
		"spec": {
			"forProvider": {},
		},
	}
	count(deny) == 0 with input as manifest
}

test_no_public_fail_publicly_accessible if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "my-public-db",
		},
		"spec": {
			"forProvider": {
				"publiclyAccessible": true,
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "PUB-001"
}

test_no_public_fail_public_access if {
	manifest := {
		"kind": "Bucket",
		"metadata": {
			"name": "my-public-bucket",
		},
		"spec": {
			"forProvider": {
				"publicAccess": true,
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "PUB-002"
}
