//go:build !race

package core

import "testing"

func skipWhereMihomoRaces(t *testing.T) { t.Helper() }

func skipWhereObservatoryRaces(t *testing.T) { t.Helper() }

const sessionChangeRounds = 100
