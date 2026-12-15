//go:build !no_xray

package xraydialer

import (
	"context"
	"reflect"
	"sync"
	"time"
	_ "unsafe"

	xnet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/grpc"
)

type dialerConf struct {
	xnet.Destination
	*internet.MemoryStreamConfig
}

// Closing an instance does not close the gRPC clients it dialed. xray keeps
// them in this map, and a client whose server never answered redials for ever.
// The two names are xray's; a rename fails the link.
//
//go:linkname globalDialerMap github.com/xtls/xray-core/transport/internet/grpc.globalDialerMap
var globalDialerMap map[dialerConf]*grpc.ClientConn

//go:linkname globalDialerAccess github.com/xtls/xray-core/transport/internet/grpc.globalDialerAccess
var globalDialerAccess sync.Mutex

// An in-flight vless dial retries for about two seconds without noticing the
// instance closed, and a retry after its client was closed opens a new one.
const grpcRetrySweep = 3 * time.Second

// Close closes the gRPC clients this instance created, then the instance.
// A client another instance dialed stays open.
func Close(inst *xrayCore.Instance) error {
	return closeInstance(inst, false)
}

// CloseAfterRetries is Close, then keeps closing clients an in-flight dial opens.
func CloseAfterRetries(inst *xrayCore.Instance) error {
	return closeInstance(inst, true)
}

func closeInstance(inst *xrayCore.Instance, sweep bool) error {
	if inst == nil {
		return nil
	}
	settings := grpcStreamSettings(inst)
	closeGRPCClients(settings)
	err := inst.Close()
	closeGRPCClients(settings)
	if sweep && len(settings) > 0 {
		go sweepGRPCClients(settings)
	}
	return err
}

func sweepGRPCClients(settings []*internet.MemoryStreamConfig) {
	deadline := time.Now().Add(grpcRetrySweep)
	for time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		closeGRPCClients(settings)
	}
}

func grpcStreamSettings(inst *xrayCore.Instance) []*internet.MemoryStreamConfig {
	manager, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || manager == nil {
		return nil
	}
	var settings []*internet.MemoryStreamConfig
	for _, handler := range manager.ListHandlers(context.Background()) {
		collectGRPCSettings(streamSettingsOf(handler), &settings)
	}
	return settings
}

func collectGRPCSettings(stream *internet.MemoryStreamConfig, settings *[]*internet.MemoryStreamConfig) {
	if stream == nil {
		return
	}
	if stream.ProtocolName == "grpc" {
		*settings = append(*settings, stream)
	}
	collectGRPCSettings(stream.DownloadSettings, settings)
}

func streamSettingsOf(handler outbound.Handler) *internet.MemoryStreamConfig {
	value := reflect.ValueOf(handler)
	if value.Kind() != reflect.Pointer || value.IsNil() {
		return nil
	}
	field := value.Elem().FieldByName("streamSettings")
	if !field.IsValid() || field.Kind() != reflect.Pointer || field.IsNil() {
		return nil
	}
	return (*internet.MemoryStreamConfig)(field.UnsafePointer())
}

func closeGRPCClients(settings []*internet.MemoryStreamConfig) {
	want := make(map[*internet.MemoryStreamConfig]struct{}, len(settings))
	for _, stream := range settings {
		if stream != nil {
			want[stream] = struct{}{}
		}
	}
	if len(want) == 0 {
		return
	}
	globalDialerAccess.Lock()
	closing := make([]*grpc.ClientConn, 0, len(want))
	for key, conn := range globalDialerMap {
		if _, ok := want[key.MemoryStreamConfig]; !ok {
			continue
		}
		delete(globalDialerMap, key)
		if conn != nil {
			closing = append(closing, conn)
		}
	}
	globalDialerAccess.Unlock()
	for _, conn := range closing {
		_ = conn.Close()
	}
}
