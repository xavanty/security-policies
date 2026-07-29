package org.common.encryption

import rego.v1

test_encryption_pass_rds_encrypted if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "my-encrypted-db",
		},
		"spec": {
			"forProvider": {
				"storageEncrypted": true,
			},
		},
	}
	count(deny) == 0 with input as manifest
}

test_encryption_pass_bucket_encrypted if {
	manifest := {
		"kind": "Bucket",
		"metadata": {
			"name": "my-encrypted-bucket",
		},
		"spec": {
			"forProvider": {
				"serverSideEncryptionConfiguration": {
					"rules": [
						{
							"applyServerSideEncryptionByDefault": {
								"sseAlgorithm": "aws:kms",
							},
						},
					],
				},
			},
		},
	}
	count(deny) == 0 with input as manifest
}

test_encryption_pass_instance_encrypted if {
	manifest := {
		"kind": "Instance",
		"metadata": {
			"name": "my-encrypted-instance",
		},
		"spec": {
			"forProvider": {
				"blockDeviceMappings": [
					{
						"deviceName": "/dev/xvda",
						"ebs": {
							"encrypted": true,
							"volumeSize": 50,
						},
					},
				],
			},
		},
	}
	count(deny) == 0 with input as manifest
}

test_encryption_fail_rds_unencrypted if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "unencrypted-db",
		},
		"spec": {
			"forProvider": {
				"storageEncrypted": false,
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "COMMON-003"
	msg.severity == "critical"
}

test_encryption_fail_rds_missing_encryption if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "missing-encryption-db",
		},
		"spec": {
			"forProvider": {},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "COMMON-003"
}

test_encryption_fail_bucket_no_encryption if {
	manifest := {
		"kind": "Bucket",
		"metadata": {
			"name": "unencrypted-bucket",
		},
		"spec": {
			"forProvider": {
				"versioning": true,
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "COMMON-003"
}

test_encryption_fail_instance_unencrypted_ebs if {
	manifest := {
		"kind": "Instance",
		"metadata": {
			"name": "unencrypted-instance",
		},
		"spec": {
			"forProvider": {
				"blockDeviceMappings": [
					{
						"deviceName": "/dev/xvda",
						"ebs": {
							"encrypted": false,
							"volumeSize": 50,
						},
					},
				],
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "COMMON-003"
}

test_encryption_fail_instance_missing_ebs_encryption if {
	manifest := {
		"kind": "Instance",
		"metadata": {
			"name": "missing-encryption-instance",
		},
		"spec": {
			"forProvider": {
				"blockDeviceMappings": [
					{
						"deviceName": "/dev/xvda",
						"ebs": {
							"volumeSize": 50,
						},
					},
				],
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "COMMON-003"
}
