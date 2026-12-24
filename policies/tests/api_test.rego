package mcp_sentinel.api_test

import data.mcp_sentinel.api

test_gateway_can_ask_and_read if {
	every request in [
		{"method": "GET", "path": ["health"]},
		{"method": "GET", "path": ["v1", "policies"]},
		{"method": "GET", "path": ["v1", "data", "mcp_sentinel", "rights"]},
		{"method": "POST", "path": ["v1", "data", "mcp_sentinel", "authz", "decision"]},
		{"method": "POST", "path": ["v1", "data", "mcp_sentinel", "authz", "access"], "params": {}},
	] {
		data.system.authz.allow with input as request
	}
}

# Aucune méthode d'écriture, sur aucun chemin, même un chemin lisible.
test_nobody_can_change_the_rules if {
	every method in ["PUT", "PATCH", "DELETE"] {
		every path in array.concat(api.readable, api.answers) {
			not data.system.authz.allow with input as {"method": method, "path": path}
		}
	}
	every method in ["PUT", "PATCH", "DELETE", "POST"] {
		every path in array.concat(api.readable, [
			["v1", "policies", "x"],
			["v1", "data"],
			["v1", "data", "mcp_sentinel", "rights", "agents"],
			["v1", "query"],
			["v1", "compile"],
			["v1", "config"],
			["v0", "data", "mcp_sentinel", "rights"],
			[],
		]) {
			not data.system.authz.allow with input as {"method": method, "path": path}
		}
	}
}

test_everything_else_is_hidden if {
	every path in [["v1", "data"], ["v1", "config"], ["v1", "data", "system"], ["metrics"], [""]] {
		not data.system.authz.allow with input as {"method": "GET", "path": path}
	}
}

test_explanations_are_refused if {
	not data.system.authz.allow with input as {
		"method": "POST",
		"path": ["v1", "data", "mcp_sentinel", "authz", "decision"],
		"params": {"explain": ["full"]},
	}
}

test_empty_request_is_refused if {
	not data.system.authz.allow with input as {}
}
