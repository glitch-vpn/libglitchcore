//go:build !windows

package core

import (
	"context"
	"net"
)

func systemResolverIsTunneled() bool { return false }

func outsideDialer() (*net.Dialer, error) { return &net.Dialer{}, nil }

func lookupPhysical(context.Context, string, uint16) ([]net.IP, error) { return nil, errResolverSilent }
