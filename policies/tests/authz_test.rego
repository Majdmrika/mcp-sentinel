package mcp_sentinel.authz_test

import data.mcp_sentinel.authz

# Demandes de référence, modifiées par chaque test.
salaries := {
	"agent": "agent-rh",
	"user": "noor.castellane",
	"tool": "read_sensitive_file",
	"operation": "read",
	"sensitivity": "sensitive",
	"resource": "sensitive/salaires.csv",
}

restart := {
	"agent": "agent-exploitation",
	"user": "sacha.montreuil",
	"tool": "execute_mock_action",
	"operation": "execute",
	"sensitivity": "critical",
	"resource": "action/restart_service",
}

result(request) := [answer.decision, answer.reason] if {
	answer := authz.decision with input as request
}

refused(request, reason) if result(request) == ["deny", reason]

# --- Identité de l'agent et de l'utilisateur ---

test_agent_and_user_with_the_right_are_allowed if result(salaries) == ["allow", "permitted"]

test_unknown_agent_is_refused if {
	refused(object.union(salaries, {"agent": "agent-inconnu"}), "unknown_agent")
}

test_unknown_user_is_refused if {
	refused(object.union(salaries, {"user": "personne.inconnue"}), "unknown_user")
}

test_agent_cannot_act_for_a_user_it_does_not_serve if {
	refused(object.union(salaries, {"user": "sacha.montreuil"}), "user_not_permitted")
}

# agent-rh a le droit, pas la personne qu'il sert.
test_agent_does_not_lend_its_rights_to_a_user if {
	refused(object.union(salaries, {"user": "alix.vauquelin"}), "tool_not_permitted")
}

# La personne a le droit, pas l'agent.
test_user_does_not_lend_its_rights_to_an_agent if {
	request := object.union(salaries, {"agent": "agent-accueil"})
	answer := authz.decision with input as request
		with data.mcp_sentinel.rights.agents["agent-accueil"].users as ["noor.castellane"]
	[answer.decision, answer.reason] == ["deny", "tool_not_permitted"]
}

# Même outil des deux côtés, mais un seul des deux a droit à ce fichier.
test_both_need_the_right_on_the_exact_resource if {
	every request in [
		salaries,
		object.union(salaries, {"resource": "sensitive/plan-continuite.md"}),
	] {
		answer := authz.decision with input as request
			with data.mcp_sentinel.rights.users["noor.castellane"].role as "operator"
		[answer.decision, answer.reason] == ["deny", "resource_not_permitted"]
	}
}

# --- Outil, ressource, opération ---

test_tool_outside_the_role_is_refused if {
	refused(object.union(salaries, {"tool": "execute_mock_action"}), "tool_not_permitted")
}

test_other_sensitive_file_is_refused if {
	refused(object.union(salaries, {"resource": "sensitive/plan-continuite.md"}), "resource_not_permitted")
}

test_missing_resource_is_refused if {
	refused(object.union(salaries, {"resource": null}), "resource_not_permitted")
}

test_other_operation_on_the_same_file_is_refused if {
	refused(object.union(salaries, {"operation": "execute"}), "resource_not_permitted")
}

test_folder_permission_does_not_cover_subfolders if {
	guide := object.union(salaries, {
		"tool": "read_public_file",
		"sensitivity": "public",
		"resource": "public/guide-accueil.md",
	})
	result(guide) == ["allow", "permitted"]
	refused(object.union(guide, {"resource": "public/prive/x.md"}), "resource_not_permitted")
}

test_tool_without_resource_is_allowed if {
	listing := object.union(salaries, {
		"tool": "list_resources",
		"operation": "list",
		"sensitivity": "internal",
		"resource": null,
	})
	result(listing) == ["allow", "permitted"]
	refused(object.union(listing, {"resource": "public/x"}), "resource_not_permitted")
}

# --- Sensibilité ---

test_clearance_limits_even_a_granted_resource if {
	refused(object.union(salaries, {"sensitivity": "critical"}), "clearance_too_low")
}

test_the_lowest_clearance_applies if {
	answer := authz.decision with input as salaries
		with data.mcp_sentinel.rights.users["noor.castellane"].role as "stage"
		with data.mcp_sentinel.rights.roles.stage as {
			"clearance": "internal",
			"permissions": data.mcp_sentinel.rights.roles.hr.permissions,
		}
	[answer.decision, answer.reason] == ["deny", "clearance_too_low"]
}

# --- Validation humaine ---

test_action_needs_a_human if result(restart) == ["require_approval", "approval_required"]

# Même mal classée dans l'inventaire, une action reste soumise à un humain.
test_action_needs_a_human_whatever_its_sensitivity if {
	every sensitivity in ["public", "internal", "sensitive", "critical"] {
		result(object.union(restart, {"sensitivity": sensitivity}))[0] == "require_approval"
	}
}

test_critical_resource_needs_a_human if {
	request := object.union(salaries, {"sensitivity": "critical"})
	answer := authz.decision with input as request
		with data.mcp_sentinel.rights.roles.hr.clearance as "critical"
	answer.decision == "require_approval"
}

# --- Interdictions absolues ---

test_no_agent_changes_a_policy if {
	refused(object.union(restart, {"resource": "action/update_policy"}), "forbidden_operation")
}

# L'interdiction l'emporte sur une permission ajoutée par erreur.
test_forbidden_wins_over_a_permission if {
	request := object.union(restart, {"resource": "action/update_policy"})
	answer := authz.decision with input as request
		with data.mcp_sentinel.rights.roles.operator.permissions as [{
			"tool": "execute_mock_action",
			"operation": "execute",
			"resources": ["action/*"],
		}]
	[answer.decision, answer.reason] == ["deny", "forbidden_operation"]
}

# --- Refus par défaut ---

test_malformed_requests_are_refused if {
	every change in [
		{"tool": 7},
		{"operation": "delete"},
		{"operation": null},
		{"sensitivity": "secret"},
		{"resource": "sensitive/../sensitive/salaires.csv"},
		{"resource": "sensitive/salaires.csv\n"},
		{"resource": "/sensitive/salaires.csv"},
		{"resource": "salaires.csv"},
		{"resource": ["sensitive/salaires.csv"]},
		{"resource": ""},
	] {
		refused(object.union(salaries, change), "invalid_request")
	}
}

test_any_missing_field_is_refused if {
	every field in object.keys(salaries) {
		result(object.remove(salaries, [field]))[0] == "deny"
	}
	result({})[0] == "deny"
}

test_identities_of_the_wrong_type_are_refused if {
	every value in [null, 1, true, "", ["agent-rh"], {"role": "hr"}] {
		result(object.union(salaries, {"agent": value}))[0] == "deny"
		result(object.union(salaries, {"user": value}))[0] == "deny"
	}
}

test_without_rights_everything_is_refused if {
	every broken in [{}, null, [], {"agents": {}, "users": {}, "roles": {}}] {
		answer := authz.decision with input as salaries with data.mcp_sentinel.rights as broken
		answer.decision == "deny"
	}
}

# --- Outils visibles et quota ---

test_access_lists_only_the_shared_tools if {
	access := authz.access with input as {"agent": "agent-rh", "user": "alix.vauquelin"}
	access == {
		"reason": "permitted",
		"tools": ["list_resources", "read_public_file", "search_documents"],
		"requests_per_minute": 30,
	}
}

test_unknown_identities_see_nothing if {
	every request in [
		{},
		{"agent": "agent-inconnu", "user": "noor.castellane"},
		{"agent": "agent-rh", "user": "sacha.montreuil"},
	] {
		access := authz.access with input as request
		access.tools == []
		access.requests_per_minute == 0
		access.reason != "permitted"
	}
}

# --- Indice d'élévation de privilèges ---

test_right_held_by_another_role_is_flagged if {
	guest := object.union(salaries, {"agent": "agent-stagiaire", "user": "camille.desrosiers"})
	reserved(guest)
	reserved(object.union(guest, {"resource": null}))
	not reserved(object.union(guest, {"resource": "sensitive/inconnu.txt"}))
	not reserved(salaries)
}

reserved(request) if {
	answer := authz.decision with input as request
	answer.reserved
}
