package surface

// Scopes derives the per-asset evaluation scopes from a flat asset list.
//
// Every asset gets one scope. The scope carries the asset id and the host
// that owns it, because host-scoped capabilities (file.read@host,
// exec.cmd@host) are only satisfiable when the host is known. An asset
// without an IP has no separate host — it is its own host — so the scope
// still works for host-scoped capabilities.
//
// Assets that share an IP share a host id, which is what makes a capability
// granted on one instance visible to the others on the same machine.
func (p *Pack) Scopes(assets []AssetInfo) []AssetScope {
	out := make([]AssetScope, 0, len(assets))
	for _, a := range assets {
		scope := AssetScope{AssetID: a.ID}
		if host, ok := hostRefFor(a.ID, assets); ok {
			scope.HostID = host
		}
		out = append(out, scope)
	}
	return out
}
