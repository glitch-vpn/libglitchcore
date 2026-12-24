package linkrelay

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
)

const (
	socksVersion       = 0x05
	socksAuthVersion   = 0x01
	methodUserPassword = 0x02
	methodNoneAccepted = 0xFF
	authSucceeded      = 0x00
	authFailed         = 0x01
	commandConnect     = 0x01

	addressIPv4   = 0x01
	addressDomain = 0x03
	addressIPv6   = 0x04

	replySucceeded           = 0x00
	replyGeneralFailure      = 0x01
	replyHostUnreachable     = 0x04
	replyCommandNotSupported = 0x07
	replyAddressNotSupported = 0x08
)

var errRefused = errors.New("SOCKS5 client refused")

// login is what a client has to know to be served.
type login struct {
	user     string
	password string
}

func newLogin() login { return login{user: randomHex(12), password: randomHex(24)} }

// negotiate authenticates the client and reads its CONNECT target. Every
// refusal is answered here, so the caller only closes the connection.
func (l login) negotiate(conn net.Conn) (string, error) {
	if err := l.authenticate(conn); err != nil {
		return "", err
	}
	return readConnectTarget(conn)
}

func (l login) authenticate(conn net.Conn) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}
	if header[0] != socksVersion {
		return errRefused
	}
	methods := make([]byte, header[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	if !slices.Contains(methods, methodUserPassword) {
		_, _ = conn.Write([]byte{socksVersion, methodNoneAccepted})
		return errRefused
	}
	if _, err := conn.Write([]byte{socksVersion, methodUserPassword}); err != nil {
		return err
	}

	version := make([]byte, 1)
	if _, err := io.ReadFull(conn, version); err != nil {
		return err
	}
	user, err := readLengthPrefixed(conn)
	if err != nil {
		return err
	}
	password, err := readLengthPrefixed(conn)
	if err != nil {
		return err
	}
	matched := subtle.ConstantTimeCompare(user, []byte(l.user)) & subtle.ConstantTimeCompare(password, []byte(l.password))
	if version[0] != socksAuthVersion || matched != 1 {
		_, _ = conn.Write([]byte{socksAuthVersion, authFailed})
		return errRefused
	}
	_, err = conn.Write([]byte{socksAuthVersion, authSucceeded})
	return err
}

func readLengthPrefixed(conn net.Conn) ([]byte, error) {
	length := make([]byte, 1)
	if _, err := io.ReadFull(conn, length); err != nil {
		return nil, err
	}
	value := make([]byte, length[0])
	_, err := io.ReadFull(conn, value)
	return value, err
}

func readConnectTarget(conn net.Conn) (string, error) {
	request := make([]byte, 4)
	if _, err := io.ReadFull(conn, request); err != nil {
		return "", err
	}
	if request[0] != socksVersion || request[2] != 0 {
		return "", errRefused
	}
	unsupportedCommand := request[1] != commandConnect

	var host string
	switch request[3] {
	case addressIPv4:
		raw := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return "", err
		}
		host = net.IP(raw).String()
	case addressIPv6:
		raw := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return "", err
		}
		host = net.IP(raw).String()
	case addressDomain:
		name, err := readLengthPrefixed(conn)
		if err != nil {
			return "", err
		}
		host = string(name)
	default:
		code := byte(replyAddressNotSupported)
		if unsupportedCommand {
			code = replyCommandNotSupported
		}
		reply(conn, code)
		return "", errRefused
	}

	// Closing with unread request bytes can discard the refusal on Windows.
	rawPort := make([]byte, 2)
	if _, err := io.ReadFull(conn, rawPort); err != nil {
		return "", err
	}
	if unsupportedCommand {
		reply(conn, replyCommandNotSupported)
		return "", errRefused
	}
	port := binary.BigEndian.Uint16(rawPort)
	if port == 0 || !isHostName([]byte(host)) {
		reply(conn, replyGeneralFailure)
		return "", errRefused
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// The versioned own-traffic relay reserves private SOCKS5 reply codes for typed failures.
func ownTrafficReply(reason owntraffic.Failure) byte {
	switch reason {
	case owntraffic.Offline:
		return 0x80
	case owntraffic.Unavailable:
		return 0x81
	case owntraffic.BootstrapRefused:
		return 0x82
	case owntraffic.NoEligibleRoute:
		return 0x83
	case owntraffic.Unsupported:
		return 0x84
	case owntraffic.AddressRejected:
		return 0x85
	case owntraffic.Identity:
		return 0x86
	case owntraffic.Stale:
		return 0x87
	default:
		return 0x88 // destinationFailure
	}
}

// isHostName admits what a name may hold on the wire and nothing a dial
// would read as something else: no empty name, no control or space byte.
func isHostName(name []byte) bool {
	if len(name) == 0 {
		return false
	}
	for _, b := range name {
		if b <= 0x20 || b == 0x7F {
			return false
		}
	}
	return true
}

// reply answers a request with the unspecified bound address, which a CONNECT
// client does not read.
func reply(conn net.Conn, code byte) {
	_, _ = conn.Write([]byte{socksVersion, code, 0x00, addressIPv4, 0, 0, 0, 0, 0, 0})
}
