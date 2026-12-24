package sharelink

import (
	"crypto/tls"
	"encoding/base64"
	"net"
	"time"
)

// IsECHConfigList tells whether a TLS client would send a hello with the base64
// list. One it cannot read fails every dial.
func IsECHConfigList(encoded string) bool {
	list, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(list) == 0 {
		return false
	}
	var hello helloConn
	_ = tls.Client(&hello, &tls.Config{ServerName: "server.example", EncryptedClientHelloConfigList: list}).Handshake()
	return hello.sent
}

// helloConn ends a handshake at its first flight.
type helloConn struct {
	net.Conn
	sent bool
}

func (c *helloConn) Write([]byte) (int, error) {
	c.sent = true
	return 0, net.ErrClosed
}

func (c *helloConn) Close() error                     { return nil }
func (c *helloConn) SetWriteDeadline(time.Time) error { return nil }
