package linkverdict

import (
	"errors"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

const (
	NotInBuild  = "not_in_build"
	Protocol    = "protocol"
	Malformed   = "malformed"
	Unsupported = "unsupported"
	Unsafe      = "unsafe"
	Invalid     = "invalid"
	Engine      = "engine"
)

type refusal struct {
	code, detail string
	cause        error
}

func (e *refusal) Error() string {
	if e.cause != nil {
		return e.detail + ": " + e.cause.Error()
	}
	return e.detail
}

func (e *refusal) Unwrap() error { return e.cause }

// New and Wrap take fixed detail text; causes are never included in a verdict.
func New(code, detail string) error { return Wrap(code, detail, nil) }

func UnsupportedDocument() error { return New(Unsupported, "outbound document is not supported") }

func Wrap(code, detail string, cause error) error {
	return &refusal{code: code, detail: detail, cause: cause}
}

type Verdict struct {
	Carried  bool   `json:"carried"`
	LaterHop bool   `json:"laterHop"`
	Code     string `json:"code"`
	Detail   string `json:"detail"`
}

func From(laterHop bool, err error) Verdict {
	if err == nil {
		return Verdict{Carried: true, LaterHop: laterHop}
	}
	var e *refusal
	if errors.As(err, &e) {
		return Verdict{LaterHop: laterHop, Code: e.code, Detail: logfmt.Scrub(e.detail)}
	}
	return Verdict{LaterHop: laterHop, Code: Engine, Detail: "the engine rejected the link configuration"}
}
