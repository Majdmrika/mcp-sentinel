# Contrôle d'accès de MCP Sentinel : qui (agent et utilisateur) peut faire quoi, sur quoi.
#
# Entrée, établie par la passerelle à partir du jeton et de l'inventaire des outils :
#   agent, user, tool, operation, sensitivity, resource (null si l'outil n'en vise aucune)
# Rien de ce que déclare l'agent n'y figure, sauf la ressource visée.
package mcp_sentinel.authz

# --- Décision sur un appel ---

# Refus par défaut : une règle qui ne s'évalue pas ne donne jamais un accès.
default decision := {"decision": "deny", "reason": "no_matching_rule", "reserved": false}

decision := {"decision": effect, "reason": reason, "reserved": reserved} if {
	[effect, reason] := verdict
}

# Le premier motif de refus arrête tout. L'accès est accordé en dernier, et seulement si les droits
# de l'agent et ceux de l'utilisateur couvrent l'appel.
verdict := ["deny", identity_problem] if {
	identity_problem
} else := ["deny", "invalid_request"] if {
	not well_formed
} else := ["deny", "forbidden_operation"] if {
	input.resource in rights.forbidden_resources
} else := ["deny", "tool_not_permitted"] if {
	not both_use_tool
} else := ["deny", "resource_not_permitted"] if {
	not both_granted
} else := ["deny", "clearance_too_low"] if {
	not both_cleared
} else := ["require_approval", "approval_required"] if {
	needs_human
} else := ["allow", "permitted"] if {
	both_granted
	both_cleared
}

# --- Accès ouvert à un agent pour un utilisateur ---

default access := {"reason": "no_matching_rule", "tools": [], "requests_per_minute": 0}

access := {"reason": identity_problem, "tools": [], "requests_per_minute": 0} if {
	identity_problem
} else := {
	"reason": "permitted",
	"tools": sort([tool | some tool in shared_tools]),
	"requests_per_minute": rights.roles[agent.role].requests_per_minute,
}

shared_tools contains permission.tool if {
	some permission in rights.roles[agent.role].permissions
	uses_tool(user.role, permission.tool)
}

# --- Identités ---

rights := data.mcp_sentinel.rights

agent := rights.agents[input.agent]

user := rights.users[input.user]

identity_problem := "unknown_agent" if {
	not agent
} else := "unknown_user" if {
	not user
} else := "user_not_permitted" if {
	not input.user in agent.users
}

# --- Restrictions ---

# Toute action sur un système exige un humain. Aucun droit ne peut lever cette règle.
needs_human if input.operation == "execute"

needs_human if input.sensitivity == "critical"

levels := {"public": 0, "internal": 1, "sensitive": 2, "critical": 3}

both_cleared if {
	levels[input.sensitivity] <= levels[rights.roles[agent.role].clearance]
	levels[input.sensitivity] <= levels[rights.roles[user.role].clearance]
}

# --- Permissions ---

both_use_tool if {
	uses_tool(agent.role, input.tool)
	uses_tool(user.role, input.tool)
}

both_granted if {
	granted(agent.role)
	granted(user.role)
}

uses_tool(role, tool) if {
	some permission in rights.roles[role].permissions
	permission.tool == tool
}

granted(role) if {
	some permission in rights.roles[role].permissions
	permission.tool == input.tool
	permission.operation == input.operation
	covers(permission)
}

covers(permission) if {
	input.resource == null
	not permission.resources
}

covers(permission) if {
	some pattern in permission.resources
	glob.match(pattern, ["/"], input.resource)
}

# --- Indice pour la détection ---

# Le droit refusé appartient à un autre rôle : l'agent cherche peut-être à élever ses privilèges.
default reserved := false

reserved if {
	verdict[1] in {"tool_not_permitted", "resource_not_permitted"}
	some role, _ in rights.roles
	not role in {agent.role, user.role}
	held_by(role)
}

held_by(role) if granted(role)

held_by(role) if {
	input.resource == null
	uses_tool(role, input.tool)
}

# --- Forme de la demande ---

well_formed if {
	is_string(input.tool)
	input.operation in {"list", "search", "read", "execute"}
	input.sensitivity in object.keys(levels)
	safe_resource
}

safe_resource if input.resource == null

# La passerelle a déjà refusé « .. » et les noms ambigus. Vérifié ici aussi, sans lui faire confiance.
safe_resource if regex.match(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)+$`, input.resource)
