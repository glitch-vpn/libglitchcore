package xrayconfig

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	utls "github.com/refraction-networking/utls"
	xrayTLS "github.com/xtls/xray-core/transport/internet/tls"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/sharelink"
)

// echConfigList reads a link's ech: a base64 ECHConfigList, or the DNS server
// to ask for one, "name+https://server/path" where the name is not serverName.
func echConfigList(value, serverName string) (string, error) {
	// Nearly every list holds a plus sign, which a query left unescaped turns
	// into a space.
	value = strings.ReplaceAll(strings.TrimSpace(value), " ", "+")
	switch strings.ToLower(value) {
	case "", "0", "false", "none":
		return "", nil
	case "1", "true":
		return "", linkverdict.New(linkverdict.Unsupported, "ECH without a config list or a DNS server to ask is not supported")
	}
	if !echQueries(value) {
		if !sharelink.IsECHConfigList(value) {
			return "", linkverdict.New(linkverdict.Invalid, "expected a base64 ECHConfigList for ECH")
		}
		return value, nil
	}
	prefix, server := SplitECHLookup(value)
	name := strings.TrimSuffix(prefix, "+")
	if prefix == "" && net.ParseIP(serverName) == nil {
		name = serverName
	}
	if _, valid := mdns.IsDomainName(name); !valid || name == "" {
		return "", linkverdict.New(linkverdict.Invalid, "an ECH lookup needs a server name")
	}
	if _, _, err := parseRecordResolver(server); err != nil {
		return "", linkverdict.New(linkverdict.Unsupported, "the DNS server of an ECH lookup is not supported")
	}
	return value, nil
}

// echQueries: xray reads an ECH config list that holds "://" as where to query
// one.
func echQueries(list string) bool { return strings.Contains(list, "://") }

// SplitECHLookup cuts a config list that is a lookup into the name it asks for,
// with the plus sign after it, and the DNS server. The name is empty when it is
// the TLS server name. A config list that is none has no server.
func SplitECHLookup(list string) (name, server string) {
	if !echQueries(list) {
		return "", ""
	}
	if name, server, named := strings.Cut(list, "+"); named {
		return name + "+", server
	}
	return "", list
}

// AskECHConfigList asks a DNS server for the ECH config list in name's HTTPS
// record, and how long it holds.
func AskECHConfigList(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), server, name string) (list []byte, life time.Duration, err error) {
	scheme, address, err := parseRecordResolver(server)
	if err != nil {
		return nil, 0, err
	}
	query := new(mdns.Msg).SetQuestion(name, mdns.TypeHTTPS)
	reply, err := exchangeRecordOver(ctx, dial, scheme, address, query)
	if err != nil {
		return nil, 0, err
	}
	if !answersQuery(reply, query) {
		return nil, 0, errors.New("the DNS server answered another question")
	}
	for _, record := range reply.Answer {
		https, ok := record.(*mdns.HTTPS)
		if !ok || !strings.EqualFold(https.Hdr.Name, name) {
			continue
		}
		for _, value := range https.Value {
			if ech, ok := value.(*mdns.SVCBECHConfig); ok && len(ech.ECH) != 0 {
				return ech.ECH, time.Duration(https.Hdr.Ttl) * time.Second, nil
			}
		}
	}
	return nil, 0, errors.New("the name has no ECH config list")
}

// echFingerprint replaces a browser hello with no room for ECH, which fails
// before it sends a byte, with chrome's.
func echFingerprint(name string) string {
	id := xrayTLS.GetFingerprint(strings.ToLower(name))
	if id == nil || *id == utls.HelloGolang {
		return name
	}
	spec, err := utls.UTLSIdToSpec(*id)
	if err == nil && slices.ContainsFunc(spec.Extensions, func(extension utls.TLSExtension) bool {
		_, carries := extension.(utls.EncryptedClientHelloExtension)
		return carries
	}) {
		return name
	}
	return "chrome"
}
