# Point d'entrée imposé par OPA (option --authorization=basic).
# OPA ne liste pas ce paquet dans ses politiques : la passerelle vérifie donc à chaque appel que cette
# protection répond. Les règles elles-mêmes sont dans mcp_sentinel/api.rego, qui est listé.
package system.authz

default allow := false

allow if data.mcp_sentinel.api.allow
