package linkverdict

import (
	"errors"
	"testing"
)

func TestCodedVerdictOmitsCause(t *testing.T) {
	const text = "Invalid key: fixture-secret."
	engineErr := errors.New(text)
	const detail = "invalid key"
	err := Wrap(Invalid, detail, engineErr)
	if !errors.Is(err, engineErr) || err.Error() != detail+": "+text {
		t.Fatalf("engine cause changed: %v", err)
	}
	if got := From(false, err); got != (Verdict{Code: Invalid, Detail: detail}) {
		t.Errorf("verdict = %+v", got)
	}
}

func TestUncodedVerdictUsesGenericEngineDetail(t *testing.T) {
	engineErr := errors.New("Invalid key: fixture-secret.")
	if got := From(false, engineErr); got != (Verdict{Code: Engine, Detail: "the engine rejected the link configuration"}) {
		t.Errorf("verdict = %+v", got)
	}
}
