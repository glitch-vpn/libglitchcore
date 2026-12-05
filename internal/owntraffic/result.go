package owntraffic

import (
	"context"
	"errors"
	"net"
)

type Failure string

const (
	InvalidPolicy    Failure = "invalidPolicy"
	MissingSelection Failure = "missingSelection"
	Unavailable      Failure = "pathUnavailable"
	Offline          Failure = "offline"
	BootstrapRefused Failure = "bootstrapRefused"
	NoEligibleRoute  Failure = "noEligibleRoute"
	Unsupported      Failure = "unsupported"
	AddressRejected  Failure = "addressRejected"
	Destination      Failure = "destinationFailure"
	Identity         Failure = "identityMismatch"
	Stale            Failure = "stale"
)

func (f Failure) Error() string { return string(f) }

func Reason(err error) Failure {
	var f Failure
	if errors.As(err, &f) {
		switch f {
		case InvalidPolicy, MissingSelection, Unavailable, Offline, BootstrapRefused,
			NoEligibleRoute, Unsupported, AddressRejected, Destination, Identity, Stale:
			return f
		}
	}
	if errors.Is(err, context.Canceled) {
		return Stale
	}
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return Unavailable
	}
	return Destination
}

type Phase string

const (
	Waiting   Phase = "waiting"
	Ready     Phase = "ready"
	NoNetwork Phase = "offline"
)

type Result struct {
	Revision   uint64  `json:"revision"`
	Generation uint64  `json:"generation"`
	Phase      Phase   `json:"phase"`
	Reason     Failure `json:"reason,omitempty"`
}

func (r Result) Failed(reason Failure) Result {
	r.Reason = reason
	r.Phase = Waiting
	if reason == Offline {
		r.Phase = NoNetwork
	}
	return r
}
