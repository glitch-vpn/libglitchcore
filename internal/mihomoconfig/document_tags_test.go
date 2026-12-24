//go:build !no_mihomo

package mihomoconfig

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
)

// A new option needs a decision about local resources, routing and limits.
func TestDocumentOptionTags(t *testing.T) {
	var lines []string
	seen := map[reflect.Type]bool{}
	var visit func(reflect.Type)
	visit = func(typ reflect.Type) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Map || typ.Kind() == reflect.Array {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || seen[typ] {
			return
		}
		seen[typ] = true
		var keys []string
		for field := range typ.Fields() {
			if !field.IsExported() {
				continue
			}
			key, _, _ := strings.Cut(field.Tag.Get("proxy"), ",")
			if key == "-" {
				continue
			}
			if key == "" {
				key = field.Name
			}
			keys = append(keys, key)
			visit(field.Type)
		}
		slices.Sort(keys)
		lines = append(lines, fmt.Sprintf("%s %s", typ.Name(), strings.Join(keys, " ")))
	}
	for _, options := range []any{
		outbound.VlessOption{}, outbound.VmessOption{}, outbound.TrojanOption{},
		outbound.ShadowSocksOption{}, outbound.ShadowSocksROption{}, outbound.Socks5Option{},
		outbound.Hysteria2Option{}, outbound.TuicOption{},
		outbound.AnyTLSOption{}, outbound.MieruOption{}, outbound.SingMuxOption{},
	} {
		visit(reflect.TypeOf(options))
	}

	// Shadowsocks decodes plugin-opts into unexported structs.
	pc := reflect.ValueOf(outbound.NewShadowSocks).Pointer()
	file, _ := runtime.FuncForPC(pc).FileLine(pc)
	files, err := filepath.Glob(filepath.Join(filepath.Dir(file), "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("cannot locate outbound source: %v", err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for spec := range ast.Preorder(f) {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				continue
			}
			var keys []string
			for _, field := range st.Fields.List {
				if field.Tag == nil {
					continue
				}
				tag, err := strconv.Unquote(field.Tag.Value)
				if err != nil {
					t.Fatal(err)
				}
				if key, _, _ := strings.Cut(reflect.StructTag(tag).Get("obfs"), ","); key != "" {
					keys = append(keys, key)
				}
			}
			if len(keys) > 0 {
				slices.Sort(keys)
				lines = append(lines, "obfs "+ts.Name.Name+" "+strings.Join(keys, " "))
			}
		}
	}
	slices.Sort(lines)
	got := strings.Join(lines, "\n") + "\n"
	want, err := os.ReadFile("testdata/document_options.txt")
	if err != nil || strings.ReplaceAll(string(want), "\r\n", "\n") != got {
		t.Errorf("check the document gate against mihomo options:\n%s", got)
	}
}
