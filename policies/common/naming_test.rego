package org.common.naming

import rego.v1

test_naming_pass_valid if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "my-production-db",
		},
	}
	count(deny) == 0 with input as manifest
}

test_naming_pass_min_length if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "ab1",
		},
	}
	count(deny) == 0 with input as manifest
}

test_naming_fail_uppercase if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "MyDatabase",
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "NAME-001"
}

test_naming_fail_too_short if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "ab",
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "NAME-001"
}

test_naming_fail_underscore if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "my_database",
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "NAME-001"
}

test_naming_fail_starts_with_hyphen if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "-mydb",
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "NAME-001"
}
