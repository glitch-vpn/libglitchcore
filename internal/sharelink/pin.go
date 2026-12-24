package sharelink

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

// HexPins writes a list of certificates' SHA-256 the way the engines read it,
// from the base64 of older panels or the separators of Hysteria's own client.
func HexPins(list string) string {
	separators := strings.NewReplacer(":", "", "-", "")
	pins := strings.Split(list, ",")
	for i, pin := range pins {
		pin = strings.TrimSpace(pin)
		if sum, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(pin, " ", "+")); err == nil && len(sum) == sha256.Size {
			pins[i] = hex.EncodeToString(sum)
		} else if digest := separators.Replace(pin); digest != "" {
			// A malformed pin must not turn into a request without a pin.
			pins[i] = digest
		}
	}
	return strings.Join(pins, ",")
}
