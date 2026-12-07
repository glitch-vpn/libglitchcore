//go:build !no_xray

package instance

import (
	"context"
	"errors"
	"slices"
	"sync"

	xrayAppLog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/common/serial"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
)

var (
	checkMu                      sync.Mutex
	checkInstance, checkStartErr = newCheckInstance()
)

func newCheckInstance() (*xrayCore.Instance, error) {
	cfg, err := (&xrayConf.Config{}).Build()
	if err != nil {
		return nil, err
	}
	StripLogApp(cfg)
	defer internet.InitSystemDialer(nil, nil)
	return xrayCore.New(cfg)
}

// StripLogApp prevents a standalone instance from replacing the session's log handler.
func StripLogApp(cfg *xrayCore.Config) {
	logType := string((&xrayAppLog.Config{}).ProtoReflect().Descriptor().FullName())
	cfg.App = slices.DeleteFunc(cfg.App, func(app *serial.TypedMessage) bool { return app.Type == logType })
}

func CheckOutbound(ob *xrayCore.OutboundHandlerConfig) (err error) {
	if checkStartErr != nil {
		return checkStartErr
	}
	checkMu.Lock()
	defer checkMu.Unlock()
	defer func() {
		if recover() != nil {
			err = errors.New("xray failed while constructing the outbound")
		}
	}()

	// core.New installs a process-wide dialer. Reuse an unstarted instance
	// and run its outbound constructor without changing the live dialer.
	manager := checkInstance.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if err := xrayCore.AddOutboundHandler(checkInstance, ob); err != nil {
		return err
	}
	handler := manager.GetHandler(ob.Tag)
	_ = manager.RemoveHandler(context.Background(), ob.Tag)
	return handler.Close()
}
