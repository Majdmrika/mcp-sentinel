# Cohérence des droits écrits dans rights/data.yaml.
package mcp_sentinel.rights_test

import data.mcp_sentinel.rights

test_every_identity_is_complete if {
	every _, agent in rights.agents {
		rights.roles[agent.role]
		count(agent.users) > 0
		every name in agent.users {
			rights.users[name]
		}
	}
	every _, user in rights.users {
		rights.roles[user.role]
	}
}

test_every_role_is_complete if {
	every _, role in rights.roles {
		role.clearance in {"public", "internal", "sensitive", "critical"}
		role.requests_per_minute >= 1
		role.requests_per_minute <= 600
		every permission in role.permissions {
			is_string(permission.tool)
			permission.operation in {"list", "search", "read", "execute"}
		}
	}
}

# Un motif désigne une ressource exacte ou un seul dossier.
test_no_pattern_is_too_wide if {
	every _, role in rights.roles {
		every permission in role.permissions {
			every pattern in object.get(permission, "resources", []) {
				regex.match(`^[A-Za-z0-9][A-Za-z0-9._-]*/([A-Za-z0-9][A-Za-z0-9._-]*|\*)$`, pattern)
			}
		}
	}
}

test_sensitive_files_and_actions_are_named_one_by_one if {
	every _, role in rights.roles {
		every permission in role.permissions {
			every pattern in object.get(permission, "resources", []) {
				not wide(pattern)
			}
		}
	}
}

wide(pattern) if {
	not startswith(pattern, "public/")
	contains(pattern, "*")
}

test_no_role_holds_a_forbidden_resource if {
	every _, role in rights.roles {
		every permission in role.permissions {
			every pattern in object.get(permission, "resources", []) {
				not pattern in rights.forbidden_resources
			}
		}
	}
}
