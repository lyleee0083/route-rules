// Package policy defines the first-match order shared by DNS and connection routing.
package policy

// Groups returns the policy layers between the global guards and the fallback.
func Groups() []string {
	return []string{
		"custom-reject", "custom-direct", "custom-proxy",
		"upstream-reject", "upstream-direct", "upstream-proxy",
	}
}
