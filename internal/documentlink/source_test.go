package documentlink

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Exercise the source shapes in the shared fixtures without an engine or a
// production subscription importer. Resolve the first entry before Encode.
func importFixture(clash, xray string) (Document, error) {
	var doc Document
	var servers []map[string]any
	var labels []string
	if clash != "" {
		doc.Scheme = Mihomo
		var src struct{ Proxies []yaml.Node }
		if err := yaml.Unmarshal([]byte(clash), &src); err != nil {
			return doc, err
		}
		for _, node := range src.Proxies {
			value, err := fixtureValue(node, 1)
			server, ok := value.(map[string]any)
			if err != nil || !ok {
				return doc, errDocument
			}
			name, ok := fixtureText(doc.Field(server, "name"))
			if !ok {
				return doc, errDocument
			}
			servers = append(servers, server)
			labels = append(labels, name)
		}
		if len(labels) > 0 {
			doc.Name = labels[0]
		}
	} else {
		doc.Scheme = Xray
		var src struct {
			Remarks   string
			Outbounds []map[string]any
		}
		d := json.NewDecoder(strings.NewReader(xray))
		d.UseNumber()
		if err := d.Decode(&src); err != nil {
			return doc, err
		}
		doc.Name, servers = src.Remarks, src.Outbounds
		for _, server := range servers {
			tag, _ := doc.Field(server, "tag").(string)
			labels = append(labels, tag)
		}
	}
	seen := make(map[int]bool)
	for i := 0; i >= 0 && i < len(servers) && !seen[i]; {
		seen[i] = true
		server := servers[i]
		if doc.Scheme == Xray && server["protocol"] == "freedom" {
			if i == 0 || !fixtureMasks(doc.Outbounds[len(doc.Outbounds)-1], server) {
				return doc, errDocument
			}
			return doc, nil
		}
		if len(doc.Outbounds) == maxHops {
			return doc, errDocument
		}
		doc.Outbounds = append(doc.Outbounds, server)
		ref, ok := fixtureRoute(doc.Scheme, server)
		if !ok || ref == "DIRECT" && doc.Scheme == Mihomo {
			return doc, errDocument
		}
		if ref == "" {
			return doc, nil
		}
		i = -1
		for j, label := range labels {
			if label == ref {
				if i >= 0 {
					return doc, errDocument
				}
				i = j
			}
		}
	}
	return doc, errDocument
}

// Let mihomo's YAML library resolve types, merges and aliases. Keep the
// original decimal digits even when the resolver would round to float64.
func fixtureValue(n yaml.Node, depth int) (any, error) {
	if depth > maxDepth || n.Style&yaml.TaggedStyle != 0 && n.ShortTag() != "!!str" {
		return nil, errDocument
	}
	switch n.Kind {
	case yaml.AliasNode:
		return fixtureValue(*n.Alias, depth+1)
	case yaml.MappingNode:
		var fields map[any]yaml.Node
		if err := n.Decode(&fields); err != nil {
			return nil, err
		}
		obj := make(map[string]any)
		for key, child := range fields {
			k, ok := key.(string)
			if !ok {
				return nil, errDocument
			}
			value, err := fixtureValue(child, depth+1)
			if err != nil {
				return nil, err
			}
			obj[k] = value
		}
		return obj, nil
	case yaml.SequenceNode:
		list := make([]any, len(n.Content))
		for i, child := range n.Content {
			value, err := fixtureValue(*child, depth+1)
			if err != nil {
				return nil, err
			}
			list[i] = value
		}
		return list, nil
	}
	switch n.ShortTag() {
	case "!!timestamp", "!!str":
		return n.Value, nil
	case "!!float":
		s := strings.ReplaceAll(n.Value, "_", "")
		if !json.Valid([]byte(s)) {
			f, err := strconv.ParseFloat(s, 64)
			if err != nil {
				return nil, err
			}
			s = strconv.FormatFloat(f, 'e', -1, 64)
		}
		return json.Number(s), nil
	}
	var scalar any
	err := n.Decode(&scalar)
	return scalar, err
}

// Match mihomo's weak string decoder for names and dialer-proxy.
func fixtureText(v any) (string, bool) {
	switch x := v.(type) {
	case nil:
		return "", true
	case string, int, int64, uint64:
		return fmt.Sprint(x), true
	case json.Number:
		f, err := x.Float64()
		return strconv.FormatFloat(f, 'E', -1, 64), err == nil
	}
	return "", false
}

func fixtureRoute(scheme string, server map[string]any) (string, bool) {
	if scheme == Mihomo {
		for k, v := range server {
			if foldKey(scheme, k) == "dialer-proxy" {
				ref, ok := fixtureText(v)
				delete(server, k)
				return ref, ok && ref != ""
			}
		}
		return "", true
	}
	stream, _ := server["streamSettings"].(map[string]any)
	sock, _ := stream["sockopt"].(map[string]any)
	ref, present := sock["dialerProxy"]
	delete(sock, "dialerProxy")
	tag, _ := ref.(string)
	if present && tag == "" {
		return "", false
	}
	http, _ := stream["xhttpSettings"].(map[string]any)
	extra, _ := http["extra"].(map[string]any)
	for _, settings := range []map[string]any{http, extra} {
		if down, ok := settings["downloadSettings"].(map[string]any); ok {
			opts, _ := down["sockopt"].(map[string]any)
			other, explicit := opts["dialerProxy"]
			delete(opts, "dialerProxy")
			if (explicit || sock["penetrate"] != true) && (explicit != present || other != ref) {
				return "", false
			}
		}
	}
	return tag, true
}

func fixtureMasks(server, helper map[string]any) bool {
	stream, _ := server["streamSettings"].(map[string]any)
	settings, _ := helper["settings"].(map[string]any)
	if len(helper) != 3 || len(settings) == 0 || stream == nil {
		return false
	}
	masks, _ := stream["finalmask"].(map[string]any)
	if masks == nil {
		masks = make(map[string]any)
		stream["finalmask"] = masks
	}
	for kind, data := range settings {
		var network string
		switch kind {
		case "fragment":
			network = "tcp"
			f, ok := data.(map[string]any)
			if !ok || f["length"] == nil || f["interval"] == nil {
				return false
			}
			f["delay"] = f["interval"]
			delete(f, "interval")
		case "noises":
			network, kind = "udp", "noise"
			items, ok := data.([]any)
			if !ok || len(items) == 0 {
				return false
			}
			for _, item := range items {
				packet, ok := item.(map[string]any)
				if !ok || packet["packet"] == nil {
					return false
				}
				scope, _ := packet["applyTo"].(string)
				switch strings.ToLower(scope) {
				case "", "ip", "all":
					delete(packet, "applyTo")
				default:
					return false
				}
				if packet["type"] == "rand" {
					packet["rand"] = packet["packet"]
					delete(packet, "packet")
					delete(packet, "type")
				}
			}
			data = map[string]any{"noise": data}
		default:
			return false
		}
		rest, _ := masks[network].([]any)
		masks[network] = append([]any{map[string]any{"type": kind, "settings": data}}, rest...)
	}
	return true
}
