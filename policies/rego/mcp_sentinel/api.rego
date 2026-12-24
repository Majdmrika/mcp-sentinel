# Ce qu'OPA accepte de faire : répondre à la passerelle et montrer ses règles. Rien d'autre.
# Une passerelle compromise ne peut donc pas s'accorder de droits.
package mcp_sentinel.api

default allow := false

allow if {
	input.method == "GET"
	input.path in readable
}

# Sans paramètre : « explain » ferait sortir le détail de l'évaluation.
allow if {
	input.method == "POST"
	input.path in answers
	count(object.get(input, "params", {})) == 0
}

readable := [
	["health"],
	["v1", "policies"],
	["v1", "data", "mcp_sentinel", "rights"],
]

answers := [
	["v1", "data", "mcp_sentinel", "authz", "decision"],
	["v1", "data", "mcp_sentinel", "authz", "access"],
]
