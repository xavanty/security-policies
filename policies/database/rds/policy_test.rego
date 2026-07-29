package org.database.rds

import rego.v1

test_rds_pass_valid if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "my-db",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-data",
				"env": "prod",
			},
		},
		"spec": {
			"forProvider": {
				"storageEncrypted": true,
				"publiclyAccessible": false,
				"deletionProtection": true,
				"engineVersion": 15,
				"backupRetentionPeriod": 14,
			},
		},
	}
	count(deny) == 0 with input as manifest
}

test_rds_pass_non_prod_no_deletion_protection if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "my-dev-db",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-data",
				"env": "dev",
			},
		},
		"spec": {
			"forProvider": {
				"storageEncrypted": true,
				"publiclyAccessible": false,
				"deletionProtection": false,
				"engineVersion": 15,
				"backupRetentionPeriod": 7,
			},
		},
	}
	count(deny) == 0 with input as manifest
}

test_rds_fail_no_encryption if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "unencrypted-db",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-data",
			},
		},
		"spec": {
			"forProvider": {
				"storageEncrypted": false,
				"publiclyAccessible": false,
				"engineVersion": 15,
				"backupRetentionPeriod": 7,
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "DB-001"
}

test_rds_fail_publicly_accessible if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "public-db",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-data",
			},
		},
		"spec": {
			"forProvider": {
				"storageEncrypted": true,
				"publiclyAccessible": true,
				"engineVersion": 15,
				"backupRetentionPeriod": 7,
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "DB-002"
}

test_rds_fail_prod_no_deletion_protection if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "prod-db",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-data",
				"env": "prod",
			},
		},
		"spec": {
			"forProvider": {
				"storageEncrypted": true,
				"publiclyAccessible": false,
				"deletionProtection": false,
				"engineVersion": 15,
				"backupRetentionPeriod": 7,
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "DB-003"
}

test_rds_fail_old_engine_version_number if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "old-db",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-data",
			},
		},
		"spec": {
			"forProvider": {
				"storageEncrypted": true,
				"publiclyAccessible": false,
				"engineVersion": 11,
				"backupRetentionPeriod": 7,
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "DB-004"
}

test_rds_fail_old_engine_version_string if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "old-db-str",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-data",
			},
		},
		"spec": {
			"forProvider": {
				"storageEncrypted": true,
				"publiclyAccessible": false,
				"engineVersion": "12.4",
				"backupRetentionPeriod": 7,
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "DB-004"
}

test_rds_fail_low_backup_retention if {
	manifest := {
		"kind": "RDSInstance",
		"metadata": {
			"name": "low-backup-db",
			"labels": {
				"owner": "team-backend",
				"cost-center": "cc-data",
			},
		},
		"spec": {
			"forProvider": {
				"storageEncrypted": true,
				"publiclyAccessible": false,
				"engineVersion": 15,
				"backupRetentionPeriod": 1,
			},
		},
	}
	count(deny) == 1 with input as manifest
	deny[msg] with input as manifest
	msg.id == "DB-005"
}
