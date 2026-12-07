//go:build integration && !no_xray && !no_mihomo

package smoke

import "testing"

func TestSmoke_MihomoResetRestoresGRPC(t *testing.T) {
	checkGRPCSessionReset(t, "mihomo")
}
