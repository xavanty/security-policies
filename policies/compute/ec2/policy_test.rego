package org.compute.ec2

import rego.v1

test_ec2_pass_valid if {
	manifest := {
		"kind": "Instance",
		"metadata": {
			"name": "my-instance",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-compute",
			},
		},
		"spec": {
			"forProvider": {
				"instanceType": "t3.medium",
				"monitoring": true,
				"blockDeviceMappings": [
					{
						"deviceName": "/dev/xvda",
						"ebs": {
							"encrypted": true,
							"volumeSize": 50,
						},
					},
				],
				"metadataOptions": {
					"httpTokens": "required",
				},
			},
		},
	}
	count(deny) == 0 with input as manifest
}

test_ec2_pass_m6i_type if {
	manifest := {
		"kind": "Instance",
		"metadata": {
			"name": "my-m6i-instance",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-compute",
			},
		},
		"spec": {
			"forProvider": {
				"instanceType": "m6i.xlarge",
				"monitoring": true,
				"blockDeviceMappings": [
					{
						"deviceName": "/dev/xvda",
						"ebs": {
							"encrypted": true,
						},
					},
				],
				"metadataOptions": {
					"httpTokens": "required",
				},
			},
		},
	}
	count(deny) == 0 with input as manifest
}

test_ec2_fail_disallowed_instance_type if {
	manifest := {
		"kind": "Instance",
		"metadata": {
			"name": "my-instance",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-compute",
			},
		},
		"spec": {
			"forProvider": {
				"instanceType": "m5.large",
				"monitoring": true,
				"blockDeviceMappings": [
					{
						"deviceName": "/dev/xvda",
						"ebs": {
							"encrypted": true,
						},
					},
				],
				"metadataOptions": {
					"httpTokens": "required",
				},
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "EC2-001"
}

test_ec2_fail_no_monitoring if {
	manifest := {
		"kind": "Instance",
		"metadata": {
			"name": "my-instance",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-compute",
			},
		},
		"spec": {
			"forProvider": {
				"instanceType": "t3.medium",
				"monitoring": false,
				"blockDeviceMappings": [
					{
						"deviceName": "/dev/xvda",
						"ebs": {
							"encrypted": true,
						},
					},
				],
				"metadataOptions": {
					"httpTokens": "required",
				},
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "EC2-002"
}

test_ec2_fail_unencrypted_ebs if {
	manifest := {
		"kind": "Instance",
		"metadata": {
			"name": "my-instance",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-compute",
			},
		},
		"spec": {
			"forProvider": {
				"instanceType": "t3.medium",
				"monitoring": true,
				"blockDeviceMappings": [
					{
						"deviceName": "/dev/xvda",
						"ebs": {
							"encrypted": false,
							"volumeSize": 50,
						},
					},
				],
				"metadataOptions": {
					"httpTokens": "required",
				},
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "EC2-003"
}

test_ec2_fail_missing_ebs_encryption if {
	manifest := {
		"kind": "Instance",
		"metadata": {
			"name": "my-instance",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-compute",
			},
		},
		"spec": {
			"forProvider": {
				"instanceType": "t3.medium",
				"monitoring": true,
				"blockDeviceMappings": [
					{
						"deviceName": "/dev/xvda",
						"ebs": {
							"volumeSize": 50,
						},
					},
				],
				"metadataOptions": {
					"httpTokens": "required",
				},
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "EC2-003"
}

test_ec2_fail_imdsv1 if {
	manifest := {
		"kind": "Instance",
		"metadata": {
			"name": "my-instance",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-compute",
			},
		},
		"spec": {
			"forProvider": {
				"instanceType": "t3.medium",
				"monitoring": true,
				"blockDeviceMappings": [
					{
						"deviceName": "/dev/xvda",
						"ebs": {
							"encrypted": true,
						},
					},
				],
				"metadataOptions": {
					"httpTokens": "optional",
				},
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "EC2-004"
}

test_ec2_fail_no_http_tokens if {
	manifest := {
		"kind": "Instance",
		"metadata": {
			"name": "my-instance",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-compute",
			},
		},
		"spec": {
			"forProvider": {
				"instanceType": "t3.medium",
				"monitoring": true,
				"blockDeviceMappings": [
					{
						"deviceName": "/dev/xvda",
						"ebs": {
							"encrypted": true,
						},
					},
				],
				"metadataOptions": {
					"httpTokens": "optional",
				},
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "EC2-004"
}

test_ec2_fail_no_metadata_options if {
	manifest := {
		"kind": "Instance",
		"metadata": {
			"name": "my-instance",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-compute",
			},
		},
		"spec": {
			"forProvider": {
				"instanceType": "t3.medium",
				"monitoring": true,
				"blockDeviceMappings": [
					{
						"deviceName": "/dev/xvda",
						"ebs": {
							"encrypted": true,
						},
					},
				],
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "EC2-004"
}
