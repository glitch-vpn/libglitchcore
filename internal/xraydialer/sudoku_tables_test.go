//go:build !no_xray

package xraydialer

import (
	"maps"
	"net"
	"net/url"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
	"github.com/xtls/xray-core/common/serial"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/sudoku"
)

// sudokuTablesOf leaves out what a dial of an earlier test still builds.
func sudokuTablesOf(passwords ...string) map[any]any {
	tables := map[any]any{}
	sudokuTables.Range(func(key, set any) bool {
		if slices.Contains(passwords, reflect.ValueOf(key).FieldByName("password").String()) {
			tables[key] = reflect.ValueOf(set).Pointer()
		}
		return true
	})
	return tables
}

func TestSudokuTablesGoWithTheInstanceThatBuiltThem(t *testing.T) {
	tables := func() int { return len(sudokuTablesOf("fixture-tables")) }
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	link := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@" + server.Addr().String() + "?security=none&encryption=none&fm=" +
		url.QueryEscape(`{"tcp":[{"type":"sudoku","settings":{"password":"fixture-tables"}}]}`)
	res, err := xrayconfig.BuildConfigResolvingAtDial(link)
	if err != nil {
		t.Fatal(err)
	}
	built, err := xrayconfig.BuildCoreConfig(res.Config, res.OutboundTags, "")
	if err != nil {
		t.Fatal(err)
	}
	instance.StripLogApp(built)
	inst, err := NewProbe(built, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = Close(inst) }()
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	conn, err := DialTCP(t.Context(), inst, "", "flow.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go func() { _, _ = conn.Write([]byte("hello")) }()
	for deadline := time.Now().Add(5 * time.Second); tables() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the mask built no table")
		}
	}
	if err := Close(inst); err != nil {
		t.Fatal(err)
	}
	if kept := tables(); kept != 0 {
		t.Errorf("%d table sets kept after the instance closed", kept)
	}
}

// Every connection opened after its table went would build and hold a copy.
func TestSudokuTablesOfARunningSessionOutliveAPing(t *testing.T) {
	stream := func(password string) *internet.StreamConfig {
		return &internet.StreamConfig{Tcpmasks: []*serial.TypedMessage{serial.ToTypedMessage(&sudoku.Config{Password: password})}}
	}
	dial := func(stream *internet.StreamConfig) {
		mask, err := stream.Tcpmasks[0].GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		client, server := net.Pipe()
		defer server.Close()
		conn, err := mask.(*sudoku.Config).WrapConnClient(client, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
	}
	kept := func() map[any]any { return sudokuTablesOf("fixture-session", "fixture-ping") }
	open := func(password string) *InstanceSockets {
		sockets := newInstanceSockets()
		t.Cleanup(sockets.Close)
		stream := stream(password)
		if err := sockets.markStream(stream, instanceSocketDial{sockets: sockets}); err != nil {
			t.Fatal(err)
		}
		dial(stream)
		return sockets
	}

	closeAsPing := func(sockets *InstanceSockets) {
		inst, err := NewProbe(&xrayCore.Config{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		probeSockets.Store(inst, sockets)
		if err := Close(inst); err != nil {
			t.Fatal(err)
		}
	}

	session := open("fixture-session")
	before := kept()
	for _, password := range []string{"fixture-ping", "fixture-session"} {
		closeAsPing(open(password))
		if after := kept(); len(after) != 1 || !maps.Equal(before, after) {
			t.Errorf("after a ping with the password %s closed: tables %v, want %v", password, after, before)
		}
	}
	closeAsPing(session)
	if after := kept(); len(after) != 0 {
		t.Errorf("%d table sets kept after the session closed", len(after))
	}
}
