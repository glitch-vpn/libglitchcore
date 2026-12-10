//go:build windows

package core

import "testing"

func TestClearedMarkLeavesTheFiltersNamedByTheProvider(t *testing.T) {
	filters, provider := trafficBlockMarkRewrite()
	if filters || !provider {
		t.Fatalf("clearing the mark rewrites filters=%t provider=%t", filters, provider)
	}
	fw := trafficBlockWFPFilter(trafficBlockFilterGUID(trafficBlockGUIDPersistent, 0), nil, fwpmFilterFlagPersistent, layerALEAuthConnectV4, 0, fwpActionBlock)
	if fw.ProviderKey != &outsideTunnelProvider {
		t.Fatal("a filter does not name the provider")
	}
	sub := trafficBlockWFPSubLayer(nil)
	if sub.ProviderKey != &outsideTunnelProvider {
		t.Fatal("the sublayer does not name the provider")
	}
	if trafficBlockMarkProvider() == outsideTunnelProvider || trafficBlockMarkProvider() != outsideTunnelKeepProvider {
		t.Fatal("clearing the mark replaces the provider the filters name")
	}
}

func TestRepairRemovesBothProviders(t *testing.T) {
	keys := trafficBlockProviderKeys()
	choice, keep := false, false
	for _, key := range keys {
		switch key {
		case outsideTunnelProvider:
			choice = true
		case outsideTunnelKeepProvider:
			keep = true
		}
	}
	if !choice || !keep || len(keys) != 2 {
		t.Fatalf("repair deletes %v", keys)
	}
	if trafficBlockMarkProvider() != outsideTunnelKeepProvider {
		t.Fatal("the keep provider is not the one repair deletes with the choice")
	}
}
