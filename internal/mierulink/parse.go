//go:build !no_mihomo

package mierulink

import (
	"encoding/hex"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/enfein/mieru/v3/apis/trafficpattern"
	"github.com/enfein/mieru/v3/pkg/appctl"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlcommon"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

var invalid = linkverdict.New(linkverdict.Malformed, "invalid mieru link")

var hostLabel = regexp.MustCompile(`^[\pL\pN_](?:[\pL\pN_-]*[\pL\pN_])?$`)

func validHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	if len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(strings.TrimSuffix(host, "."), ".") {
		if len(label) > 63 || !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func profile(link string) (*pb.ClientProfile, error) {
	base, _, _ := strings.Cut(link, "#")
	scheme, _, _ := strings.Cut(base, "://")
	if strings.EqualFold(scheme, "mierus") {
		p, err := appctl.URLToClientProfile(base)
		if err != nil {
			return nil, invalid
		}
		// The simple reader silently maps unknown enum strings to zero.
		u, _ := url.Parse(base)
		q := u.Query()
		if v := q.Get("multiplexing"); v != "" && v != p.GetMultiplexing().GetLevel().String() {
			return nil, invalid
		}
		if v := q.Get("handshake-mode"); v != "" && v != p.GetHandshakeMode().String() {
			return nil, invalid
		}
		if v := q.Get("mtu"); v != "" && v != strconv.Itoa(int(p.GetMtu())) {
			return nil, invalid
		}
		return p, nil
	}
	c, err := appctl.URLToClientConfig(base)
	if err != nil {
		return nil, invalid
	}
	if c.GetActiveProfile() == "" {
		if len(c.Profiles) != 1 {
			return nil, invalid
		}
		return c.Profiles[0], nil
	}
	p, err := appctl.GetActiveProfileFromConfig(c, c.GetActiveProfile())
	if err != nil {
		return nil, invalid
	}
	return p, nil
}

func Parse(link string) (Server, error) {
	if !IsLink(link) || len(link) > 64<<10 {
		return Server{}, invalid
	}
	p, err := profile(link)
	if err != nil || len(p.GetServers()) != 1 {
		return Server{}, invalid
	}
	endpoint := p.Servers[0]
	host := endpoint.GetDomainName()
	if host == "" {
		host = endpoint.GetIpAddress()
	}
	if !validHost(host) {
		return Server{}, invalid
	}
	s := Server{Name: p.GetProfileName(), Host: host, Username: p.GetUser().GetName(), Password: p.GetUser().GetPassword()}
	if len(endpoint.PortBindings) == 0 {
		return Server{}, invalid
	}
	// The bindings are ways to one server, and mihomo takes one. The first is
	// the one its owner wrote first and the one a list of servers shows.
	endpoint.PortBindings = endpoint.PortBindings[:1]
	b := endpoint.PortBindings[0]
	s.Port, s.Transport = int(b.GetPort()), b.GetProtocol().String()
	if s.Port == 0 {
		s.PortRange = b.GetPortRange()
		lo, hi, _ := strings.Cut(s.PortRange, "-")
		s.Port, _ = strconv.Atoi(lo)
		last, _ := strconv.Atoi(hi)
		// The validation below lays the range out.
		if last-s.Port >= MaxPorts && s.Port > 0 && last <= 65535 {
			return Server{}, linkverdict.New(linkverdict.Unsupported, "too many mieru ports")
		}
		if s.Port < 1 || last < s.Port || last > 65535 {
			return Server{}, invalid
		}
	}
	if appctlcommon.ValidateClientConfigSingleProfile(p) != nil {
		return Server{}, invalid
	}
	if p.GetDialer() != nil {
		return s, linkverdict.New(linkverdict.Unsupported, "unsupported mieru dialer")
	}
	// mieru's client writes the hash beside the password into what it exports.
	if hash := p.GetUser().GetHashedPassword(); hash != "" &&
		(s.Password == "" || !strings.EqualFold(hash, hex.EncodeToString(cipher.HashPassword([]byte(s.Password), []byte(s.Username))))) {
		return s, linkverdict.New(linkverdict.Unsupported, "unsupported mieru hashed password")
	}
	if mtu := p.GetMtu(); mtu != 0 && mtu != common.DefaultMTU {
		return s, linkverdict.New(linkverdict.Unsupported, "unsupported mieru MTU")
	}
	if p.Multiplexing != nil {
		s.Multiplexing = p.Multiplexing.GetLevel().String()
	}
	if p.HandshakeMode != nil {
		s.Handshake = p.GetHandshakeMode().String()
	}
	if p.TrafficPattern != nil {
		s.TrafficPattern = trafficpattern.Encode(p.TrafficPattern)
	}
	return s, nil
}
