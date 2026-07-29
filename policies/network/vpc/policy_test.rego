package org.network.vpc

import rego.v1

test_vpc_pass_valid if {
	manifest := {
		"kind": "VPC",
		"metadata": {
			"name": "my-vpc",
			"labels": {
				"owner": "team-infra",
				"cost-center": "cc-network",
			},
		},
		"spec": {
			"forProvider": {
				"cidrBlock": "10.0.0.0/16",
				"enableDnsSupport": true,
				"enableDnsHostnames": true,
			},
		},
	}
	count(deny) == 0 with input as manifest
}

test_subnet_pass_private if {
	manifest := {
		"kind": "Subnet",
		"metadata": {
			"name": "my-private-subnet",
			"labels": {
				"owner": "team-infra",
				"cost-center": "cc-network",
			},
		},
		"spec": {
			"forProvider": {
				"cidrBlock": "10.0.1.0/24",
				"mapPublicIpOnLaunch": false,
			},
		},
	}
	count(deny) == 0 with input as manifest
}

test_sg_pass_restricted_cidr if {
	manifest := {
		"kind": "SecurityGroup",
		"metadata": {
			"name": "my-sg",
			"labels": {
				"owner": "team-infra",
				"cost-center": "cc-network",
			},
		},
		"spec": {
			"forProvider": {
				"ingress": [
					{
						"cidrBlocks": ["10.0.0.0/8"],
						"fromPort": 22,
						"toPort": 22,
					},
					{
						"cidrBlocks": ["0.0.0.0/0"],
						"fromPort": 443,
						"toPort": 443,
					},
				],
			},
		},
	}
	count(deny) == 0 with input as manifest
}

test_subnet_fail_public_ip_launch if {
	manifest := {
		"kind": "Subnet",
		"metadata": {
			"name": "my-public-subnet",
			"labels": {
				"owner": "team-infra",
				"cost-center": "cc-network",
			},
		},
		"spec": {
			"forProvider": {
				"cidrBlock": "10.0.1.0/24",
				"mapPublicIpOnLaunch": true,
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "NET-001"
}

test_sg_fail_ssh_open if {
	manifest := {
		"kind": "SecurityGroup",
		"metadata": {
			"name": "my-open-sg",
			"labels": {
				"owner": "team-infra",
				"cost-center": "cc-network",
			},
		},
		"spec": {
			"forProvider": {
				"ingress": [
					{
						"cidrBlocks": ["0.0.0.0/0"],
						"fromPort": 22,
						"toPort": 22,
					},
				],
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "NET-002"
}

test_sg_fail_ssh_open_no_labels if {
	manifest := {
		"kind": "SecurityGroup",
		"metadata": {
			"name": "my-open-sg-no-labels",
		},
		"spec": {
			"forProvider": {
				"ingress": [
					{
						"cidrBlocks": ["0.0.0.0/0"],
						"fromPort": 22,
						"toPort": 22,
					},
				],
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "NET-002"
}

test_sg_pass_ssh_open_with_public_label if {
	manifest := {
		"kind": "SecurityGroup",
		"metadata": {
			"name": "my-public-sg",
			"labels": {
				"owner": "team-infra",
				"cost-center": "cc-network",
				"public": "true",
			},
		},
		"spec": {
			"forProvider": {
				"ingress": [
					{
						"cidrBlocks": ["0.0.0.0/0"],
						"fromPort": 22,
						"toPort": 22,
					},
					{
						"cidrBlocks": ["0.0.0.0/0"],
						"fromPort": 3389,
						"toPort": 3389,
					},
				],
			},
		},
	}
	count(deny) == 0 with input as manifest
}

test_sg_fail_rdp_open if {
	manifest := {
		"kind": "SecurityGroup",
		"metadata": {
			"name": "my-rdp-sg",
			"labels": {
				"owner": "team-infra",
				"cost-center": "cc-network",
			},
		},
		"spec": {
			"forProvider": {
				"ingress": [
					{
						"cidrBlocks": ["0.0.0.0/0"],
						"fromPort": 3389,
						"toPort": 3389,
					},
				],
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "NET-002"
}

test_vpc_fail_no_dns_support if {
	manifest := {
		"kind": "VPC",
		"metadata": {
			"name": "my-vpc",
			"labels": {
				"owner": "team-infra",
				"cost-center": "cc-network",
			},
		},
		"spec": {
			"forProvider": {
				"cidrBlock": "10.0.0.0/16",
				"enableDnsSupport": false,
				"enableDnsHostnames": true,
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "NET-003"
}

test_vpc_fail_no_dns_hostnames if {
	manifest := {
		"kind": "VPC",
		"metadata": {
			"name": "my-vpc",
			"labels": {
				"owner": "team-infra",
				"cost-center": "cc-network",
			},
		},
		"spec": {
			"forProvider": {
				"cidrBlock": "10.0.0.0/16",
				"enableDnsSupport": true,
				"enableDnsHostnames": false,
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "NET-003"
}

test_vpc_fail_no_dns_both if {
	manifest := {
		"kind": "VPC",
		"metadata": {
			"name": "my-vpc",
			"labels": {
				"owner": "team-infra",
				"cost-center": "cc-network",
			},
		},
		"spec": {
			"forProvider": {
				"cidrBlock": "10.0.0.0/16",
				"enableDnsSupport": false,
				"enableDnsHostnames": false,
			},
		},
	}
	count(deny) == 2 with input as manifest
}
