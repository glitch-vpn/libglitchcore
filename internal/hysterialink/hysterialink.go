// Package hysterialink reads Hysteria2 share links without an engine.
package hysterialink

import (
	"cmp"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/sharelink"
)

// Link holds what the server has to be given, which Parse refuses when it cannot
// be read, and what tunes the client, which is then left at zero.
type Link struct {
	Host, Password     string
	Port               int
	SNI                string
	Obfs, ObfsPassword string            // "", "salamander" or "gecko"
	OtherMasks         []json.RawMessage // UDP masks the fields above do not say
	Query              url.Values        // as written, with the whole fm

	MinPacketSize, MaxPacketSize int    // gecko's
	Ports                        string // ranges to hop between: sorted, apart, at most maxPortRanges
	HopMin, HopMax               int    // seconds
	Up, Down                     uint64 // bits per second
	Congestion, BBRProfile       string // in lower case, a name Xray knows
	Windows                      Windows
}

// Windows are QUIC receive windows in bytes.
type Windows struct {
	InitStream, MaxStream, InitConnection, MaxConnection uint64
}

func IsLink(link string) bool {
	scheme, _, ok := strings.Cut(link, "://")
	return ok && (strings.EqualFold(scheme, "hy2") || strings.EqualFold(scheme, "hysteria2"))
}

func Parse(link string) (Link, error) {
	var l Link
	if !IsLink(link) {
		return l, linkverdict.New(linkverdict.Protocol, "expected a Hysteria2 link")
	}
	// net/url accepts one numeric port. Keep a list aside while it reads the rest.
	scheme, rest, _ := strings.Cut(link, "://")
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority := rest[:end]
	hostport := authority[strings.LastIndexByte(authority, '@')+1:]
	_, spec, err := net.SplitHostPort(hostport)
	if err == nil && spec != "" {
		first := spec
		if i := strings.IndexAny(spec, ",-"); i >= 0 {
			first = spec[:i]
		}
		if _, err := strconv.ParseUint(first, 10, 16); err != nil {
			return l, linkverdict.New(linkverdict.Malformed, "invalid port in Hysteria2 link")
		}
		link = scheme + "://" + strings.TrimSuffix(authority, spec) + first + rest[end:]
	}
	u, err := sharelink.ParseURL(link, "Hysteria2")
	if err != nil || u.Hostname() == "" {
		return l, linkverdict.New(linkverdict.Malformed, "malformed Hysteria2 link")
	}
	l.Host = u.Hostname()
	l.Port, err = strconv.Atoi(cmp.Or(u.Port(), "443"))
	if err != nil || l.Port < 1 || l.Port > 65535 {
		l.Port = 0
		return l, linkverdict.New(linkverdict.Invalid, "invalid port in Hysteria2 link")
	}
	l.Password = u.User.Username()
	if pass, ok := u.User.Password(); ok {
		l.Password += ":" + pass
	}
	l.Query = sharelink.ParseQuery(u.RawQuery)
	return l, l.readSettings(spec)
}

// scalar takes a number or a string, and anything else as if it were not there.
type scalar string

func (s *scalar) UnmarshalJSON(raw []byte) error {
	var n json.Number
	if json.Unmarshal(raw, (*string)(s)) != nil && json.Unmarshal(raw, &n) == nil {
		*s = scalar(n)
	}
	return nil
}

type finalMask struct {
	UDP        []json.RawMessage
	QUICParams struct {
		Congestion, BBRProfile, BrutalUp, BrutalDown            scalar
		UDPHop                                                  struct{ Ports, Interval scalar }
		InitStreamReceiveWindow, MaxStreamReceiveWindow         scalar
		InitConnectionReceiveWindow, MaxConnectionReceiveWindow scalar
	}
}

// ReadFinalMask reads fm for a server whose other settings are written elsewhere.
func ReadFinalMask(port int, fm string) (Link, error) {
	l := Link{Port: port, Query: url.Values{"fm": {fm}}}
	return l, l.readSettings("")
}

func (l *Link) readSettings(addressPorts string) error {
	q := l.Query
	first := func(keys ...string) string {
		for _, key := range keys {
			if v := strings.TrimSpace(q.Get(key)); v != "" {
				return v
			}
		}
		return ""
	}
	l.SNI = first("sni", "peer")
	l.Obfs, l.ObfsPassword = strings.ToLower(first("obfs")), q.Get("obfs-password")
	switch l.Obfs {
	case "", "none", "plain":
		l.Obfs, l.ObfsPassword = "", ""
	case "salamander", "gecko":
	default:
		return linkverdict.New(linkverdict.Engine, "unknown Hysteria2 obfuscation")
	}
	sizes := first("obfs-min-packet-size", "minPacketSize") + "-" + first("obfs-max-packet-size", "maxPacketSize")

	var fm finalMask
	if raw := first("fm"); raw != "" && !decode([]byte(raw), &fm) {
		return linkverdict.New(linkverdict.Invalid, "invalid Hysteria2 final mask")
	}
	var hopPorts, hopInterval scalar
	salamander := false
	for _, raw := range fm.UDP {
		var mask struct {
			Type     scalar
			Settings struct {
				Password, PacketSize        scalar
				Mode, Interval, RemotePorts scalar
				RemoteIPs                   []json.RawMessage
			}
		}
		decode(raw, &mask)
		s := mask.Settings
		switch strings.ToLower(string(mask.Type)) {
		case "salamander":
			password := cmp.Or(string(s.Password), l.ObfsPassword)
			// Each one listed covers the packet again.
			if password == "" || salamander || l.ObfsPassword != "" && password != l.ObfsPassword {
				l.OtherMasks = append(l.OtherMasks, raw)
				continue
			}
			salamander = true
			l.ObfsPassword = password
			l.Obfs = cmp.Or(l.Obfs, "salamander")
			// Some links call it salamander outside the mask.
			if size := strings.TrimSpace(string(s.PacketSize)); size != "" && size != "0" && size != "0-0" {
				l.Obfs, sizes = "gecko", size
			}
		case "udphop":
			// Its ports are not known to be open on the link's own address
			// when it names others.
			if strings.EqualFold(string(s.Mode), "intervallocal") || len(s.RemoteIPs) > 0 {
				continue
			}
			hopPorts, hopInterval = cmp.Or(hopPorts, s.RemotePorts), cmp.Or(hopInterval, s.Interval)
		default:
			l.OtherMasks = append(l.OtherMasks, raw)
		}
	}
	if l.Obfs != "" && l.ObfsPassword == "" {
		return linkverdict.New(linkverdict.Invalid, "missing password for Hysteria2 obfuscation")
	}
	if l.Obfs == "gecko" {
		l.MinPacketSize, l.MaxPacketSize = packetSizes(sizes)
	}

	quic := fm.QUICParams
	for _, list := range []string{addressPorts, first("mport"), first("ports"), string(hopPorts), string(quic.UDPHop.Ports)} {
		if ports := portRanges(list); ports != "" && ports != strconv.Itoa(l.Port) {
			l.Ports = ports
			break
		}
	}
	l.HopMin, l.HopMax = hopSeconds(cmp.Or(first("hop-interval", "mportHopInt", "hopInterval", "hop_interval"),
		string(hopInterval), string(quic.UDPHop.Interval)))
	// A bare number is megabits in the query and bits in Xray's mask.
	l.Up = cmp.Or(bitsPerSecond(first("up", "upmbps"), 1e6), bitsPerSecond(string(quic.BrutalUp), 1))
	l.Down = cmp.Or(bitsPerSecond(first("down", "downmbps"), 1e6), bitsPerSecond(string(quic.BrutalDown), 1))
	l.Congestion = known(cmp.Or(first("congestion"), string(quic.Congestion)), "bbr", "reno", "brutal", "force-brutal")
	l.BBRProfile = known(cmp.Or(first("bbr-profile", "bbrProfile"), string(quic.BBRProfile)), "standard", "aggressive", "conservative")
	l.Windows = Windows{
		window(quic.InitStreamReceiveWindow), window(quic.MaxStreamReceiveWindow),
		window(quic.InitConnectionReceiveWindow), window(quic.MaxConnectionReceiveWindow),
	}
	return nil
}

// decode is false for text that is not JSON. A value of another type than v
// expects, such as the [] PHP writes for an empty object, leaves its field alone.
func decode(raw []byte, v any) bool {
	var mismatch *json.UnmarshalTypeError
	err := json.Unmarshal(raw, v)
	return err == nil || errors.As(err, &mismatch)
}

// SplitFinalMask parts the masks of fm from its QUIC parameters. Without a mask
// to read the first is empty.
func SplitFinalMask(fm string) (masks string, quicParams json.RawMessage) {
	if strings.TrimSpace(fm) == "" {
		return "", nil
	}
	var parts map[string]json.RawMessage
	if json.Unmarshal([]byte(fm), &parts) != nil {
		var empty []json.RawMessage
		if json.Unmarshal([]byte(fm), &empty) == nil && len(empty) == 0 {
			return "", nil
		}
		return fm, nil
	}
	for name, raw := range parts {
		if strings.EqualFold(name, "quicParams") {
			quicParams = raw
			delete(parts, name)
		} else if (strings.EqualFold(name, "tcp") || strings.EqualFold(name, "udp")) && string(raw) == "{}" { // PHP's empty list
			delete(parts, name)
		}
	}
	if len(parts) == 0 {
		return "", quicParams
	}
	raw, _ := json.Marshal(parts)
	return string(raw), quicParams
}
