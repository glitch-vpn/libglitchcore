//go:build !no_xray

package xraydialer

import (
	"context"
	_ "unsafe" // for go:linkname

	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type transportDialer = func(context.Context, xrayNet.Destination, *internet.MemoryStreamConfig) (stat.Connection, error)

// transportDialers is where Xray finds the dialer of a stream's transport. It
// lets a transport be registered once and never replaced.
//
//go:linkname transportDialers github.com/xtls/xray-core/transport/internet.transportDialerCache
var transportDialers map[string]transportDialer
