//go:build !no_mihomo

package mihomoconfig

import (
	"fmt"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
)

// CheckLink builds and closes one adapter without using it to dial.
func CheckLink(link, fingerprint string) (laterHop bool, err error) {
	proxy, laterHop, err := openProxy(link, fingerprint)
	if err != nil {
		return false, err
	}
	if err := proxy.Close(); err != nil {
		return false, err
	}
	return laterHop, nil
}

func OpenProxy(link string) (C.Proxy, error) {
	proxy, _, err := openProxy(link, "")
	return proxy, err
}

func openProxy(link, fingerprint string) (C.Proxy, bool, error) {
	pmap, err := standaloneProxyMap(link, fingerprint)
	if err != nil {
		return nil, false, fmt.Errorf("parse link: %w", err)
	}
	proxy, err := adapter.ParseProxy(pmap)
	if err != nil {
		return nil, false, fmt.Errorf("build proxy: %w", err)
	}
	return proxy, refuseEchLookup(pmap) == nil, nil
}
