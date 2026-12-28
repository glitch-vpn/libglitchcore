//go:build !race && !no_mihomo

package mihomoconfig

import "testing"

func skipWhereAmneziaWGRaces(t *testing.T) { t.Helper() }
