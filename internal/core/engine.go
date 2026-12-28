package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// EngineStartRequest: engine-specific knobs go in Opts to keep the FFI ABI stable.
type EngineStartRequest struct {
	Config    string            `json:"config"`
	TunFD     int               `json:"tunFd"`
	DNS       string            `json:"dns"`
	LogLevel  int               `json:"logLevel"`
	Opts      map[string]string `json:"opts,omitempty"`
	DNSConfig *dnsconfig.Config `json:"dnsConfig,omitempty"`

	// The Windows service receives these settings alongside the JSON request.
	tunMTU, tunUDPTimeoutSec int
}

func ownTrafficFromRequest(req EngineStartRequest) (*owntraffic.Policy, error) {
	raw, present := req.Opts[ownTrafficOption]
	if !present {
		return nil, nil
	}
	policy, err := owntraffic.DecodePolicy([]byte(raw))
	return &policy, err
}

// dnsFromRequest: falls back to the legacy DNS string; disableIPv6 rides on the DNS intent.
// An entry the engines would fail the start on is refused here, naming it.
func dnsFromRequest(req EngineStartRequest, engine string) (dnsconfig.Config, error) {
	var cfg dnsconfig.Config
	switch {
	case req.DNSConfig != nil:
		cfg = *req.DNSConfig
	case strings.TrimSpace(req.DNS) != "":
		cfg = dnsconfig.Config{Servers: []string{req.DNS}}
	}
	cfg.DisableIPv6 = boolOpt(req.Opts["disableIPv6"])
	// mihomo's proxy-mode inbound never applies the filter, and a mihomo tunnel
	// start with no mode runs fake-ip; xray takes the mode as given.
	effective := cfg
	if engine == "mihomo" {
		if proxyPortFromOpts(req.Opts) > 0 {
			return cfg, nil
		}
		if strings.TrimSpace(effective.Mode) == "" {
			effective.Mode = dnsconfig.ModeFakeIP
		}
	}
	if err := effective.Validate(engine); err != nil {
		return dnsconfig.Config{}, fmt.Errorf("dnsConfig: %w", err)
	}
	return cfg, nil
}

func boolOpt(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// engineOpts parsed from Opts; engines ignore unsupported fields.
type engineOpts struct {
	managedServerDNS bool
	routing          routing.Profile
	dns              dnsconfig.Config
	dnsServer        string // the request's plain resolvers, beside the intent
	logLevel         int
	strategy         string // balancer strategy ("" = engine default)
	proxyPort        int    // >0 = loopback proxy mode, no TUN
	tunMTU           int
	tunUDPTimeoutSec int
	// fake-IP->domain mapping is never disabled (fake-ip can't route without it).
	sniffing bool
	probeURL string
	liveness livenessTimings
	// Only xray VLESS and VMess get mux pools; muxConcurrency == 0 disables mux.
	muxConcurrency  int
	xudpConcurrency int
	fingerprint     string
	// Caller-supplied dir with geoip.dat/geosite.dat, applied in the process
	// that runs the engine (crosses the service IPC inside the request).
	// "" = the Initialize-time default.
	geoAssetsDir string
	proxyUser    string // both empty = open inbound
	proxyPass    string
	// External-IP resolution (IPEvent); on unless explicitly disabled.
	resolveIP bool
	ipEchoV4  string // "" = default echo service
	ipEchoV6  string
	// What the platform that opened the session calls it, 0 for no name. A
	// change of session keeps the platform's session, so it does not read this.
	platformSession int64
}

func optsFromRequest(req EngineStartRequest, engine string) (engineOpts, error) {
	o := req.Opts
	sniffing := true
	if v, ok := o["sniffing"]; ok && strings.TrimSpace(v) != "" {
		sniffing = boolOpt(v)
	}
	resolveIP := true
	if v, ok := o["resolveExternalIp"]; ok && strings.TrimSpace(v) != "" {
		resolveIP = boolOpt(v)
	}
	prof, err := routingFromOpts(o)
	if err != nil {
		return engineOpts{}, err
	}
	dns, err := dnsFromRequest(req, engine)
	if err != nil {
		return engineOpts{}, err
	}
	policy, policyErr := ownTrafficFromRequest(req)
	managedCapable := ownTrafficEnabled() && ownTrafficAdapterFor(engine).open != nil
	if managedCapable {
		if policyErr != nil {
			return engineOpts{}, fmt.Errorf("ownTraffic: %w", owntraffic.Reason(policyErr))
		}
		if policy != nil && !appTraffic.hasSession() {
			return engineOpts{}, fmt.Errorf("ownTraffic: %w", owntraffic.Unavailable)
		}
	}
	managedServerDNS := managedCapable && policy != nil
	tunMTU, tunUDPTimeoutSec := currentTun2SocksConfig()
	if validTunMTU(req.tunMTU) {
		tunMTU = req.tunMTU
	}
	if validTunUDPTimeout(req.tunUDPTimeoutSec) {
		tunUDPTimeoutSec = req.tunUDPTimeoutSec
	}
	return engineOpts{
		managedServerDNS: managedServerDNS,
		routing:          prof,
		dns:              dns,
		dnsServer:        req.DNS,
		logLevel:         req.LogLevel,
		strategy:         o["balancerStrategy"],
		proxyPort:        proxyPortFromOpts(o),
		tunMTU:           tunMTU,
		tunUDPTimeoutSec: tunUDPTimeoutSec,
		sniffing:         sniffing,
		probeURL:         probeURLOpt(o["probeUrl"]),
		liveness:         livenessTimingsFromOpts(o),
		muxConcurrency:   intOpt(o["muxConcurrency"]),
		xudpConcurrency:  intOpt(o["xudpConcurrency"]),
		fingerprint:      strings.TrimSpace(o["fingerprint"]),
		geoAssetsDir:     geoAssetsDirOpt(o["geoAssetsDir"]),
		proxyUser:        o["proxyUser"],
		proxyPass:        o["proxyPass"],
		resolveIP:        resolveIP,
		ipEchoV4:         probeURLOpt(o["ipv4EchoUrl"]),
		ipEchoV6:         probeURLOpt(o["ipv6EchoUrl"]),
		platformSession:  platformSessionOf(req),
	}, nil
}

// platformSessionOf is 0 for anything but a positive number.
func platformSessionOf(req EngineStartRequest) int64 {
	session, err := strconv.ParseInt(strings.TrimSpace(req.Opts["platformSession"]), 10, 64)
	if err != nil || session < 0 {
		return 0
	}
	return session
}

func intOpt(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0
	}
	return n
}

// geoAssetsDirOpt rejects relative paths - the engine may run in a service
// process whose working directory the caller cannot know.
func geoAssetsDirOpt(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if !filepath.IsAbs(s) {
		logfmt.Warnf("[Engine] ignoring relative geoAssetsDir %q (want an absolute path)", s)
		return ""
	}
	return s
}

// probeURLOpt rejects non-http(s) URLs so a typo can't break health checks.
func probeURLOpt(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		logfmt.Warnf("[Engine] ignoring invalid probeUrl %q (want http(s)://...)", s)
		return ""
	}
	return s
}

// Engine: one-at-a-time is enforced by handlers, not the registry.
type Engine interface {
	ID() string
	Start(x *CoreController, req EngineStartRequest) int32
	Stop(x *CoreController) int32
	IsRunning(x *CoreController) int32
}

var engineRegistry = map[string]Engine{}

func registerEngine(e Engine) { engineRegistry[e.ID()] = e }

// readEngineTraffic is the session of this process, never the service's.
func (x *CoreController) readEngineTraffic() (rx, tx uint64, running bool) {
	s := x.current.Load()
	if s == nil {
		return 0, 0, false
	}
	rx, tx = s.traffic()
	return rx, tx, true
}

func proxyPortFromOpts(o map[string]string) int {
	n, err := strconv.Atoi(strings.TrimSpace(o["proxyPort"]))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// CSV rule keys the core does not read. A caller sending them would connect
// without the rules it means, so their presence fails the start.
var legacyRuleKeys = []string{"proxyRules", "directRules", "blockRules", "bypassCountries"}

// routingFromOpts: "routingTiers" is a JSON array of {block,direct,proxy,routes}
// and "routingTargets" the {version,servers,groups,chains} the routes name.
// Malformed tiers or targets fail the start instead of degrading - silently
// dropping block rules would bypass the kill-switch, and a route that reached
// nothing would send its traffic where the user did not ask.
func routingFromOpts(o map[string]string) (routing.Profile, error) {
	for _, key := range legacyRuleKeys {
		if _, ok := o[key]; ok {
			return routing.Profile{}, fmt.Errorf("%s is not read; send the rules as routingTiers", key)
		}
	}
	p := routing.Profile{
		Mode: o["routingMode"],
		// Raw: only xray knows the value set, and engine.go cannot import
		// xrayconfig (untagged file), so xrayStart normalizes it in place.
		DomainStrategy: strings.TrimSpace(o["domainStrategy"]),
		LocalNetworks:  boolOpt(o["localNetworksDirect"]),
		DisableIPv6:    boolOpt(o["disableIPv6"]),
		DisableUDP:     boolOpt(o["disableUDP"]),
	}
	if raw := strings.TrimSpace(o["routingTiers"]); raw != "" {
		// DisallowUnknownFields: a misspelled "block" would otherwise parse as
		// an empty tier and drop the kill-switch rules it was meant to carry.
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p.Tiers); err != nil {
			return routing.Profile{}, fmt.Errorf("routingTiers: %w", err)
		}
		if dec.More() {
			return routing.Profile{}, fmt.Errorf("routingTiers: trailing data after the tier list")
		}
		// "null" decodes without error into no tiers, which would drop every
		// rule - including the kill-switch ones - as quietly as a typo.
		if p.Tiers == nil {
			return routing.Profile{}, fmt.Errorf("routingTiers: null is not a tier list")
		}
	}
	if raw := strings.TrimSpace(o["routingTargets"]); raw != "" {
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p.Targets); err != nil {
			return routing.Profile{}, fmt.Errorf("routingTargets: %w", err)
		}
		if dec.More() {
			return routing.Profile{}, fmt.Errorf("routingTargets: trailing data after the targets")
		}
		if p.Targets == nil {
			return routing.Profile{}, fmt.Errorf("routingTargets: null is not a targets object")
		}
	}
	if err := p.Validate(); err != nil {
		return routing.Profile{}, fmt.Errorf("routing: %w", err)
	}
	return p, nil
}

func (x *CoreController) localEngineRunning(e Engine) bool {
	return e.IsRunning(x) == glitchCoreResultSuccess
}

func (x *CoreController) anyLocalEngineRunning() bool {
	return x.localRunningEngineID() != ""
}

// Casing the engines use in their own lifecycle messages; clients may match it.
func engineDisplayName(id string) string {
	switch id {
	case "xray":
		return "Xray"
	default:
		return id
	}
}

func (x *CoreController) localRunningEngineID() string {
	for id, e := range engineRegistry {
		if x.localEngineRunning(e) {
			return id
		}
	}
	return ""
}

// Forwards to the Windows service when useServiceIPC is set; proxy mode stays in-process.
func (x *CoreController) engineStart(id string, req EngineStartRequest) int32 {
	e, ok := engineRegistry[id]
	if !ok {
		logfmt.Errorf("[Engine] start rejected: unknown engine %q", id)
		return glitchCoreResultError
	}
	if sessionSwapAsked(req) {
		return x.requestSessionChange(id, req)
	}
	policy, seedErr := ownTrafficFromRequest(req)
	if seedErr != nil {
		reason := owntraffic.Reason(seedErr)
		logfmt.Warnf("[Engine] own traffic policy seed refused: %v", reason)
		if ownTrafficEnabled() && ownTrafficAdapterFor(id).open != nil {
			if x == nil {
				return glitchCoreResultError
			}
			return x.refuseStart(platformSessionOf(req), func() {
				x.emitEngineError(engineDisplayName(id), "invalid opts: ownTraffic", reason)
			})
		}
	} else if err := installOwnTrafficPolicy(policy); err != nil {
		logfmt.Warnf("[Engine] own traffic policy seed refused: %v", owntraffic.Reason(err))
	}
	if useServiceIPC && proxyPortFromOpts(req.Opts) <= 0 {
		serviceHoldAsked.Store(false)
		InvalidateOwnTraffic()
		if err := startAfterPings(func() error { return serviceEngineStart(id, req) }); err != nil {
			logfmt.Errorf("[Engine] service start failed for %q: %v", id, err)
			if errors.Is(err, errServiceUnavailable) {
				return glitchCoreResultServiceUnavailable
			}
			if x != nil {
				x.emitStatus(EngineError, startFailureText(id, err))
			}
			return glitchCoreResultError
		}
		return glitchCoreResultSuccess
	}
	if useServiceIPC {
		endServiceHoldForProxy()
	}
	return e.Start(x, req)
}

// requestSessionChange asks the process that has the session. The paths the app
// borrows live until the change is made, so nothing of them is touched here: a
// client hears of it as the service's own go.
func (x *CoreController) requestSessionChange(id string, request EngineStartRequest) int32 {
	if !useServiceIPC || x.anyLocalEngineRunning() {
		return x.changeSession(id, request)
	}
	if proxyPortFromOpts(request.Opts) > 0 {
		return glitchCoreResultReplace
	}
	if ownTrafficEnabled() {
		policy, err := ownTrafficFromRequest(request)
		// The DLL owns a separate broker whose policy is installed by a fresh
		// start. A service swap cannot change both brokers together.
		if err == nil && (policy != nil || appTraffic.hasSession()) {
			return glitchCoreResultReplace
		}
	}
	var result int32
	err := startAfterPings(func() (err error) {
		result, err = serviceSessionChange(id, request)
		return err
	})
	if err != nil {
		logfmt.Errorf("[Engine] service change to %q failed: %v", id, err)
		if errors.Is(err, errServiceUnavailable) {
			return glitchCoreResultServiceUnavailable
		}
		return glitchCoreResultError
	}
	return result
}

// Stops whichever process actually runs the engine: an in-process (proxy-mode)
// session must never translate into a stop of the service's session.
func (x *CoreController) engineStop(id string) int32 {
	e, ok := engineRegistry[id]
	if !ok {
		logfmt.Errorf("[Engine] stop rejected: unknown engine %q", id)
		return glitchCoreResultError
	}
	if useServiceIPC && !x.localEngineRunning(e) {
		InvalidateOwnTraffic()
		if err := serviceEngineStop(id); err != nil {
			logfmt.Errorf("[Engine] service stop failed for %q: %v", id, err)
			return glitchCoreResultError
		}
		return glitchCoreResultSuccess
	}
	return e.Stop(x)
}

func (x *CoreController) engineIsRunning(id string) int32 {
	e, ok := engineRegistry[id]
	if !ok {
		return glitchCoreResultError
	}
	if x.localEngineRunning(e) {
		return glitchCoreResultSuccess
	}
	if useServiceIPC {
		running, err := serviceEngineStatus(id)
		if err != nil {
			logfmt.Warnf("[Engine] service status failed for %q: %v", id, err)
			return glitchCoreResultServiceUnavailable
		}
		if running {
			return glitchCoreResultSuccess
		}
	}
	return glitchCoreResultError
}

func (x *CoreController) activeEngineID() string {
	if s := x.current.Load(); s != nil {
		return s.engine
	}
	if id := x.localRunningEngineID(); id != "" {
		return id
	}
	if !useServiceIPC {
		return ""
	}
	id, supported, err := serviceActiveEngineID()
	if err != nil {
		logfmt.Warnf("[Engine] service status failed: %v", err)
		return ""
	}
	if supported {
		return id
	}
	for id := range engineRegistry {
		if x.engineIsRunning(id) == glitchCoreResultSuccess {
			return id
		}
	}
	return ""
}

func coreCapabilities() string {
	ids := make([]string, 0, len(engineRegistry))
	for id := range engineRegistry {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	features := []string{"serverEvent", "ipEvent", "routeTargets", "linkRelay", "linkCheck"}
	if ownTrafficEnabled() {
		features = append(features, "ownTrafficV1")
	}
	if sessionSwapSupported {
		features = append(features, "sessionSwap", "sessionSwapId", "sessionSwapOf", "sessionSwapMayLack")
		if runtime.GOOS == "android" {
			features = append(features, "androidSessionGuard")
		}
	}
	if hotspotSupported {
		features = append(features, "hotspotSharing")
	}
	if trafficBlockSupported {
		features = append(features, "trafficBlock")
	}
	if fetchPassSupported {
		features = append(features, "fetchPass")
	}
	payload := struct {
		Engines  []string          `json:"engines"`
		Versions map[string]string `json:"versions"`
		Features []string          `json:"features"`
	}{
		Engines:  ids,
		Versions: engineVersions(),
		Features: features,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return `{"engines":[]}`
	}
	return string(b)
}
