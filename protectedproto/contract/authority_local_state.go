//go:build rs4dev

package contract

func (a *Authority) FloorLocal() Floor {
	if a == nil || a.self != a {
		return Floor{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.floor
}
