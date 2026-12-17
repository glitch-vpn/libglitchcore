//go:build integration

package smoke

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
)

// stubDNS is a minimal UDP responder: it answers every A query with one fixed
// address and records the names it was asked for, so a test can tell which of
// two resolvers the engine actually used.
type stubDNS struct {
	addr  string
	conn  net.PacketConn
	mu    sync.Mutex
	names []string
	reply net.IP
}

func startStubDNS(t *testing.T, reply string) *stubDNS {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &stubDNS{addr: conn.LocalAddr().String(), conn: conn, reply: net.ParseIP(reply).To4()}
	t.Cleanup(func() { _ = conn.Close() })
	go s.serve()
	return s
}

func (s *stubDNS) serve() {
	buf := make([]byte, 512)
	for {
		n, from, err := s.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		name, qEnd, ok := parseQuestion(buf[:n])
		if !ok {
			continue
		}
		s.mu.Lock()
		s.names = append(s.names, name)
		s.mu.Unlock()
		_, _ = s.conn.WriteTo(answerA(buf[:qEnd], s.reply), from)
	}
}

func (s *stubDNS) asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.names...)
}

// parseQuestion returns the QNAME of a single-question query and the offset
// just past the question section.
func parseQuestion(msg []byte) (string, int, bool) {
	if len(msg) < 13 || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return "", 0, false
	}
	var labels []string
	i := 12
	for i < len(msg) {
		l := int(msg[i])
		i++
		if l == 0 {
			break
		}
		if l > 63 || i+l > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[i:i+l]))
		i += l
	}
	if i+4 > len(msg) {
		return "", 0, false
	}
	return strings.Join(labels, "."), i + 4, true
}

// answerA echoes the question back with one A record appended.
func answerA(query []byte, ip net.IP) []byte {
	resp := append([]byte(nil), query...)
	resp[2] |= 0x80 // QR: response
	binary.BigEndian.PutUint16(resp[6:8], 1)
	rr := []byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4}
	return append(append(resp, rr...), ip...)
}
