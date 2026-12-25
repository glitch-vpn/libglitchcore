//go:build !no_xray && !no_mihomo

// Command cutcount measures where a network cuts connections to VPN servers.
//
// Some networks let only the start of a connection through and drop the rest in
// silence. For each link in a file it asks one small page over one connection,
// one request after another, and counts what came before the silence, then
// downloads 256 KB through the same server for comparison. The results name a
// server by its place in the file only. It is no part of the library: what it
// finds sets carriedBytes in internal/pinger/carry.go.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	mihomoLog "github.com/metacubex/mihomo/log"
	xrayLog "github.com/xtls/xray-core/common/log"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/glitch-vpn/libglitchcore/internal/vmesslink"
)

const (
	muxConcurrency = 8
	fileSize       = 256 << 10
)

type measurement struct {
	page, file  string
	mostAnswers int
	silence     time.Duration
	fingerprint string
}

type quiet struct{}

func (quiet) Handle(xrayLog.Message) {}

func main() {
	linksFile := flag.String("links", "links.txt", "a text file with one server link on each line")
	resultsFile := flag.String("out", "results.txt", "where to write the results")
	runs := flag.Int("runs", 5, "how many times to measure each server")
	ways := flag.String("ways", "xray,mihomo,mux", "the engines to measure over; mux is xray with one shared connection")
	var m measurement
	flag.StringVar(&m.page, "page", "https://www.google.com/generate_204", "the small page to ask")
	flag.StringVar(&m.file, "file", fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", fileSize), "the file to download, of 256 KB or more")
	flag.IntVar(&m.mostAnswers, "answers", 150, "stop asking the page after this many answers")
	flag.DurationVar(&m.silence, "silence", 6*time.Second, "how long nothing has to come for a silence")
	flag.StringVar(&m.fingerprint, "fingerprint", "", "the TLS fingerprint the app is set to, if any")
	flag.Parse()

	// The engines' own lines name the servers.
	log.SetOutput(io.Discard)
	mihomoLog.SetLevel(mihomoLog.SILENT)
	xrayLog.RegisterHandler(quiet{})
	watchSockets()

	links, err := readLinks(*linksFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Cannot read the links from %s.\n", *linksFile)
		waitForEnter()
		os.Exit(1)
	}
	out, err := os.Create(*resultsFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Cannot write to %s.\n", *resultsFile)
		waitForEnter()
		os.Exit(1)
	}
	defer out.Close()
	both := io.MultiWriter(os.Stdout, out)
	fmt.Fprintf(both, "%d servers, %d runs each, started %s\n", len(links), *runs, time.Now().Format("2006-01-02 15:04 -07:00"))
	for i, link := range links {
		fmt.Fprintf(both, "\nServer %d: %s\n", i+1, kind(link))
		for _, way := range strings.Split(*ways, ",") {
			m.measure(both, strings.TrimSpace(way), link, *runs)
		}
	}
	fmt.Fprintln(both, "\nDone.")
	waitForEnter()
}

// waitForEnter keeps the window of a program started by a double click.
func waitForEnter() {
	fmt.Println("Press Enter to close.")
	_, _ = fmt.Scanln()
}

func readLinks(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var links []string
	for line := range strings.Lines(strings.TrimPrefix(string(data), "\ufeff")) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "//") {
			links = append(links, line)
		}
	}
	if len(links) == 0 {
		return nil, errors.New("no links")
	}
	return links, nil
}

// kind says what a server speaks, with nothing that tells which server it is.
func kind(link string) string {
	scheme, _, ok := strings.Cut(link, "://")
	if !ok {
		return "not a link"
	}
	words := []string{strings.ToLower(scheme)}
	add := func(known []string, value string) {
		if value = strings.ToLower(value); slices.Contains(known, value) {
			words = append(words, value)
		}
	}
	var query url.Values
	if vmesslink.IsLink(link) {
		if vmess, err := vmesslink.Parse(link); err == nil {
			query = vmess.Params
		}
	} else if address, err := url.Parse(link); err == nil {
		query = address.Query()
	}
	add([]string{"tcp", "raw", "ws", "grpc", "xhttp", "splithttp", "httpupgrade", "kcp", "h2", "http", "quic"}, query.Get("type"))
	add([]string{"tls", "reality", "none"}, query.Get("security"))
	add([]string{"xtls-rprx-vision", "xtls-rprx-vision-udp443"}, query.Get("flow"))
	return strings.Join(words, " ")
}

func (m measurement) measure(out io.Writer, way, link string, runs int) {
	engine, settings := way, pinger.SessionSettings{Fingerprint: m.fingerprint}
	if way == "mux" {
		scheme, _, _ := strings.Cut(strings.ToLower(link), "://")
		if scheme != "vless" && scheme != "vmess" || strings.Contains(link, "vision") {
			return
		}
		engine, settings.MuxConcurrency = "xray", muxConcurrency
	}
	opened, err := pinger.Open(context.Background(), engine, link, settings)
	if err != nil {
		fmt.Fprintf(out, "  %s: does not carry this link\n", way)
		return
	}
	opened.Release()

	for run := range runs {
		counted := m.askThePage(engine, link, settings)
		file := m.download(engine, link, settings)
		fmt.Fprintf(out, "  %s, run %d: %s | file: %s\n", way, run+1, counted, file)
	}
	result := pinger.Measure(pinger.Request{Engine: engine, Links: []string{link}, ProbeURL: m.page, CheckCut: true, SessionSettings: settings})[0]
	switch {
	case result.Alive:
		fmt.Fprintf(out, "  %s, the app's ping: %d ms\n", way, result.DelayMs)
	case result.Error == pinger.ErrCut.Error():
		fmt.Fprintf(out, "  %s, the app's ping: cut\n", way)
	default:
		fmt.Fprintf(out, "  %s, the app's ping: no answer\n", way)
	}
}

// askThePage opens the link anew and asks the page over one connection until
// nothing comes.
func (m measurement) askThePage(engine, link string, settings pinger.SessionSettings) string {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sockets := countSockets()
	defer sockets.stop()
	opened, err := pinger.Open(ctx, engine, link, settings)
	if err != nil {
		return "did not open"
	}
	defer opened.Release()
	transport := &http.Transport{DialContext: opened.Dial}
	defer transport.CloseIdleConnections()

	for answers := 0; ; answers++ {
		if answers == m.mostAnswers {
			return fmt.Sprintf("%d answers and no silence, %s", answers, sockets.total())
		}
		reused := true
		asked, giveUp := context.WithTimeout(ctx, m.silence)
		request, err := http.NewRequestWithContext(httptrace.WithClientTrace(asked, &httptrace.ClientTrace{
			GotConn: func(got httptrace.GotConnInfo) { reused = got.Reused },
		}), http.MethodGet, m.page, nil)
		if err != nil {
			giveUp()
			return "the page's address is wrong"
		}
		response, err := transport.RoundTrip(request)
		if err == nil {
			_, err = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
		}
		silent := asked.Err() != nil
		giveUp()
		switch {
		case err != nil && answers == 0:
			return "no answer"
		case err != nil && silent:
			return fmt.Sprintf("%d answers, %s, then silence", answers, sockets.total())
		case err != nil || answers > 0 && !reused:
			return fmt.Sprintf("%d answers, %s, then the connection closed", answers, sockets.total())
		}
	}
}

func (m measurement) download(engine, link string, settings pinger.SessionSettings) string {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opened, err := pinger.Open(ctx, engine, link, settings)
	if err != nil {
		return "did not open"
	}
	defer opened.Release()
	transport := &http.Transport{DialContext: opened.Dial}
	defer transport.CloseIdleConnections()
	silence := time.AfterFunc(m.silence, cancel)
	defer silence.Stop()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, m.file, nil)
	if err != nil {
		return "the file's address is wrong"
	}
	start := time.Now()
	response, err := transport.RoundTrip(request)
	if err != nil {
		return "no answer"
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Sprintf("refused with %d", response.StatusCode)
	}
	received := 0
	body := bufio.NewReader(response.Body)
	for buffer := make([]byte, 4096); received < fileSize; {
		n, err := body.Read(buffer)
		received += n
		if n > 0 {
			silence.Reset(m.silence)
		}
		if err != nil {
			break
		}
	}
	switch {
	case received >= fileSize:
		return fmt.Sprintf("whole in %.1f s", time.Since(start).Seconds())
	case ctx.Err() != nil:
		return fmt.Sprintf("%.1f KB, then silence", float64(received)/1000)
	default:
		return fmt.Sprintf("%.1f KB, then it closed", float64(received)/1000)
	}
}
