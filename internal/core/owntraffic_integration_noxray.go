//go:build integration && no_xray

package core

func enableXrayManagedSocketsForIntegrationTest() func() {
	return func() {}
}
