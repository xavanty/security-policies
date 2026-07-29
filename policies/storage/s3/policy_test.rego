package org.storage.s3

import rego.v1

test_s3_pass_valid if {
	manifest := {
		"kind": "Bucket",
		"metadata": {
			"name": "my-secure-bucket",
			"labels": {
				"owner": "team-data",
				"cost-center": "cc-storage",
			},
		},
		"spec": {
			"forProvider": {
				"versioning": true,
				"serverSideEncryptionConfiguration": {
					"rules": [
						{
							"applyServerSideEncryptionByDefault": {
								"sseAlgorithm": "aws:kms",
							},
						},
					],
				},
				"acl": "private",
				"publicAccessBlockConfiguration": {
					"blockPublicPolicy": true,
					"blockPublicAcls": true,
					"ignorePublicAcls": true,
					"restrictPublicBuckets": true,
				},
			},
		},
	}
	count(deny) == 0 with input as manifest
}

test_s3_fail_no_versioning if {
	manifest := {
		"kind": "Bucket",
		"metadata": {
			"name": "my-bucket",
			"labels": {
				"owner": "team-data",
				"cost-center": "cc-storage",
			},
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
				"acl": "private",
				"publicAccessBlockConfiguration": {
					"blockPublicPolicy": true,
				},
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "S3-001"
}

test_s3_fail_no_encryption if {
	manifest := {
		"kind": "Bucket",
		"metadata": {
			"name": "my-bucket",
			"labels": {
				"owner": "team-data",
				"cost-center": "cc-storage",
			},
		},
		"spec": {
			"forProvider": {
				"versioning": true,
				"acl": "private",
				"publicAccessBlockConfiguration": {
					"blockPublicPolicy": true,
				},
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "S3-002"
}

test_s3_fail_no_sse_algorithm if {
	manifest := {
		"kind": "Bucket",
		"metadata": {
			"name": "my-bucket",
			"labels": {
				"owner": "team-data",
				"cost-center": "cc-storage",
			},
		},
		"spec": {
			"forProvider": {
				"versioning": true,
				"serverSideEncryptionConfiguration": {
					"rules": [
						{
							"applyServerSideEncryptionByDefault": {},
						},
					],
				},
				"acl": "private",
				"publicAccessBlockConfiguration": {
					"blockPublicPolicy": true,
				},
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "S3-002"
}

test_s3_fail_public_read_acl if {
	manifest := {
		"kind": "Bucket",
		"metadata": {
			"name": "my-bucket",
			"labels": {
				"owner": "team-data",
				"cost-center": "cc-storage",
			},
		},
		"spec": {
			"forProvider": {
				"versioning": true,
				"serverSideEncryptionConfiguration": {
					"rules": [
						{
							"applyServerSideEncryptionByDefault": {
								"sseAlgorithm": "aws:kms",
							},
						},
					],
				},
				"acl": "public-read",
				"publicAccessBlockConfiguration": {
					"blockPublicPolicy": true,
				},
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "S3-003"
}

test_s3_fail_public_read_write_acl if {
	manifest := {
		"kind": "Bucket",
		"metadata": {
			"name": "my-bucket",
			"labels": {
				"owner": "team-data",
				"cost-center": "cc-storage",
			},
		},
		"spec": {
			"forProvider": {
				"versioning": true,
				"serverSideEncryptionConfiguration": {
					"rules": [
						{
							"applyServerSideEncryptionByDefault": {
								"sseAlgorithm": "AES256",
							},
						},
					],
				},
				"acl": "public-read-write",
				"publicAccessBlockConfiguration": {
					"blockPublicPolicy": true,
				},
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "S3-003"
}

test_s3_fail_no_block_public_policy if {
	manifest := {
		"kind": "Bucket",
		"metadata": {
			"name": "my-bucket",
			"labels": {
				"owner": "team-data",
				"cost-center": "cc-storage",
			},
		},
		"spec": {
			"forProvider": {
				"versioning": true,
				"serverSideEncryptionConfiguration": {
					"rules": [
						{
							"applyServerSideEncryptionByDefault": {
								"sseAlgorithm": "aws:kms",
							},
						},
					],
				},
				"acl": "private",
				"publicAccessBlockConfiguration": {
					"blockPublicPolicy": false,
				},
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "S3-004"
}
