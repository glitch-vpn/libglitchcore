package pinger

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// network is what lies between a client and a server for each connection. The
// zero value carries everything at once.
type network struct {
	delay     time.Duration // one way
	packets   int           // carried both ways together before silence, 0 for no limit
	downBytes int           // carried to the client before silence, 0 for no limit
	// lost says whether a packet sent at that time is lost. It is sent again
	// after waits that double, as TCP does.
	lost func(sent time.Time) bool

	// What was carried, all connections together.
	up, down, carried atomic.Int64 // carried is in packets
}

const packetSize = 1400

// firstRetransmit is Windows' first wait. Linux's is shorter.
const firstRetransmit = 300 * time.Millisecond

// join carries client to server and back. A packet is what one read of up to
// 1400 bytes brings: small writes that arrive together count as one, so a real
// network counts as many or more.
func (n *network) join(client, server net.Conn) {
	var packets atomic.Int64
	type packet struct {
		data []byte
		due  time.Time
	}
	carry := func(to, from net.Conn, limit int, total *atomic.Int64) {
		line := make(chan packet, 4096)
		go func() {
			defer to.Close()
			for p := range line {
				time.Sleep(time.Until(p.due))
				if _, err := to.Write(p.data); err != nil {
					break
				}
			}
			for range line {
			}
		}()
		defer close(line)
		carried := 0
		for {
			data := make([]byte, packetSize)
			size, err := from.Read(data)
			if err != nil {
				return
			}
			if n.packets > 0 && packets.Add(1) > int64(n.packets) {
				continue
			}
			if limit > 0 {
				size = min(size, limit-carried)
			}
			if size == 0 {
				continue
			}
			carried += size
			total.Add(int64(size))
			n.carried.Add(1)
			sent := time.Now()
			for wait := firstRetransmit; n.lost != nil && n.lost(sent); wait *= 2 {
				sent = sent.Add(wait)
			}
			line <- packet{data[:size], sent.Add(n.delay)}
		}
	}
	go carry(server, client, 0, &n.up)
	go carry(client, server, n.downBytes, &n.down)
}

// relay puts n before the server at target and returns the port to reach it by.
func (n *network) relay(t testing.TB, target int) int {
	t.Helper()
	return serve(t, func(client net.Conn) {
		server, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(target)))
		if err != nil {
			client.Close()
			return
		}
		n.join(client, server)
	})
}

func serve(t testing.TB, handle func(net.Conn)) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go handle(conn)
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

// socksServer carries each CONNECT to its destination, with no login.
func socksServer(t testing.TB) int {
	return serve(t, func(client net.Conn) {
		defer client.Close()
		head := make([]byte, 262)
		if _, err := io.ReadFull(client, head[:2]); err != nil {
			return
		}
		_, _ = io.ReadFull(client, head[:head[1]])
		_, _ = client.Write([]byte{5, 0})
		if _, err := io.ReadFull(client, head[:4]); err != nil {
			return
		}
		var host string
		switch head[3] {
		case 1:
			_, _ = io.ReadFull(client, head[:4])
			host = net.IP(head[:4]).String()
		case 3:
			_, _ = io.ReadFull(client, head[:1])
			length := int(head[0])
			_, _ = io.ReadFull(client, head[:length])
			host = string(head[:length])
		default:
			return
		}
		_, _ = io.ReadFull(client, head[:2])
		server, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(head[:2])))))
		if err != nil {
			return
		}
		defer server.Close()
		_, _ = client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go func() {
			_, _ = io.Copy(server, client)
			_ = server.Close()
		}()
		_, _ = io.Copy(client, server)
	})
}
