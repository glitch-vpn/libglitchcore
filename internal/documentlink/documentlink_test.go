package documentlink

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		ID, Scheme, Name, Input, Link string
		YAML, Xray, InvalidLink       string
		SourceName                    *string
		Unsupported                   bool
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors {
		t.Run(v.ID, func(t *testing.T) {
			if v.InvalidLink != "" {
				if _, err := Parse(v.InvalidLink); err == nil {
					t.Fatal("reader accepted an invalid link")
				}
				return
			}
			if v.YAML != "" || v.Xray != "" || v.Unsupported {
				if v.YAML == "" && v.Xray == "" {
					t.Fatal("missing source")
				}
				src, err := importFixture(v.YAML, v.Xray)
				if v.Unsupported {
					if err == nil || v.Link != "" || v.Input != "" {
						t.Fatal("unsupported source produced a document")
					}
					return
				}
				if err != nil || src.Scheme != v.Scheme {
					t.Fatal("source import failed")
				}
				raw, err := json.Marshal(src.Outbounds)
				if err != nil {
					t.Fatal(err)
				}
				if link, err := Encode(src.Scheme, src.Name, raw); err != nil || link != v.Link {
					t.Fatal("source did not produce the exact link")
				}
			}
			name := v.Name
			if v.SourceName != nil {
				name = *v.SourceName
			}
			link, err := Encode(v.Scheme, name, []byte(v.Input))
			if v.Link == "" {
				if err == nil || link != "" || strings.Contains(err.Error(), "never-quote-this") {
					t.Fatal("invalid input did not produce a safe refusal")
				}
				if _, err := Parse(v.Scheme + "://" + base64.RawURLEncoding.EncodeToString([]byte(v.Input))); err == nil {
					t.Fatal("reader accepted an invalid document")
				}
				return
			}
			if err != nil || link != v.Link {
				t.Fatalf("encoding did not match the exact vector: %v", err)
			}
			doc, err := Parse(v.Link)
			if err != nil || doc.Scheme != v.Scheme || doc.Name != v.Name {
				t.Fatalf("parsed metadata did not match the vector: %v", err)
			}
			for _, server := range doc.Outbounds {
				if doc.Scheme == Xray && doc.Field(server, "protocol") == "freedom" {
					t.Fatal("a mask helper cannot be a stored server")
				}
			}
			raw, err := json.Marshal(doc.Outbounds)
			if err != nil {
				t.Fatal(err)
			}
			if again, err := Encode(doc.Scheme, doc.Name, raw); err != nil || again != v.Link {
				t.Fatalf("round trip did not match the exact vector: %v", err)
			}
		})
	}
}

func TestRenameKeepsPayload(t *testing.T) {
	for _, c := range []struct{ scheme, label string }{{Xray, "TaG"}, {Mihomo, "Name"}} {
		raw := `[{"` + c.label + `":"proxy-2","nested":{"tag":"keep","name":"keep"}}]`
		doc, err := Parse(c.scheme + "://" + base64.RawURLEncoding.EncodeToString([]byte(raw)))
		if err != nil || len(doc.Outbounds[0]) != 1 {
			t.Errorf("%s reader retained the source label", c.scheme)
		}
		want := c.scheme + "://" + base64.RawURLEncoding.EncodeToString([]byte(`[{"nested":{"name":"keep","tag":"keep"}}]`))
		for _, input := range []string{raw, strings.Replace(raw, "proxy-2", "proxy-3", 1)} {
			link, err := Encode(c.scheme, "", []byte(input))
			if err != nil || link != want {
				t.Errorf("%s rename changed the stored payload", c.scheme)
			}
		}
	}
}

func TestLimitsAndMalformed(t *testing.T) {
	valid := `[{"password":"never-quote-this"}]`
	wrap := func(s string) string { return "xray://" + base64.RawURLEncoding.EncodeToString([]byte(s)) }
	link := wrap(valid)
	if got, err := Encode(Xray, "", []byte(strings.Repeat(" ", MaxSize)+valid)); err != nil || got != link {
		t.Error("source whitespace counted against the link size")
	}
	if got, err := Encode(Xray, "\n\x00\u2029", []byte(valid)); err != nil || got != link {
		t.Error("empty filtered name left a fragment")
	}
	name := strings.Repeat("n", 65536-len(link)-1)
	if got, err := Encode("xray", name, []byte(valid)); len(got) != 65536 || err != nil {
		t.Fatalf("at size limit: %d, %v", len(got), err)
	}
	if _, err := Parse(link + "#" + name); err != nil {
		t.Fatal(err)
	}
	if _, err := Encode("xray", name+"n", []byte(valid)); err == nil {
		t.Fatal("oversize name accepted")
	}
	for _, payload := range []string{
		"[" + strings.Repeat("{},", 15) + "{}]",
		`[{"nested":` + strings.Repeat("[", 30) + "0" + strings.Repeat("]", 30) + "}]",
	} {
		if _, err := Parse(wrap(payload)); err != nil {
			t.Fatalf("rejected a document at the count or depth limit: %v", err)
		}
	}
	for label, bad := range map[string]string{
		"size":    link + "#n" + name,
		"padding": link + "=", "trailing bits": "xray://W3t9XR",
		"base64 newline": link[:10] + "\n" + link[10:], "query": link + "?q=never-quote-this",
		"name escape": link + "#never-quote-this%", "name delimiter": link + "#never-quote-this#",
		"name control": link + "#never-quote-this%0A", "name utf8": link + "#%FF",
		"utf8":      wrap(`[{"never-quote-this":"` + "\xff" + `"}]`),
		"surrogate": wrap(`[{"never-quote-this":"\ud800"}]`),
		"depth":     wrap(`[{"never-quote-this":` + strings.Repeat("[", 31) + "0" + strings.Repeat("]", 31) + "}]"),
		"count":     wrap("[" + strings.Repeat("{},", 16) + "{}]"),
		"empty":     wrap("[]"), "nonobject": wrap("[null]"),
		"version":        wrap(`{"version":2}`),
		"trailing JSON":  wrap(valid + " {}"),
		"key control":    wrap(`[{"never-quote-this\n":true}]`),
		"large exponent": wrap(`[{"never-quote-this":1e10000}]`),
		"overflow":       wrap(`[{"never-quote-this":1e309}]`),
		"underflow":      wrap(`[{"never-quote-this":1e-324}]`),
		"duplicate":      wrap(`[{"never-quote-this":{"a":true,"\u0061":false}}]`),
	} {
		t.Run(label, func(t *testing.T) {
			if _, err := Parse(bad); err == nil || strings.Contains(err.Error(), "never-quote-this") || strings.Contains(err.Error(), bad) {
				t.Fatal("invalid link did not produce a safe refusal")
			}
		})
	}
	if doc, err := Parse("XRAY://" + strings.TrimPrefix(link, "xray://") + "#A%2bB"); err != nil || doc.Name != "A+B" {
		t.Fatalf("alternate scheme/escape case: %q, %v", doc.Name, err)
	}
}
