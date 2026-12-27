package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

// EnrolOptions is what the install scripts give the agent.
type EnrolOptions struct {
	ServerURL     string
	Token         string // empty when the agent is only starting
	Ring          string
	StateFile     string
	CACertFile    string
	PinSHA256     string
	AllowAutoHeal bool
}

// ErrNotEnrolled means that there is no credential, and no token to get one with.
var ErrNotEnrolled = errors.New("agent not yet enrolled; provide --server and --enrol-token (or --print-telemetry / --self-check)")

// ErrNotChecked means that this endpoint has a credential, and the server could not say whether it still works.
var ErrNotChecked = errors.New("could not check the enrolment")

// Refused reports whether the server does not know this endpoint. It may have been removed there, or the server may have
// been restored from a backup that is older than the endpoint.
func Refused(err error) bool {
	var answer *StatusError
	return errors.As(err, &answer) && answer.Code == http.StatusUnauthorized
}

// Enrol returns this endpoint's credential. One that works is kept, so installing again is an upgrade. With a token, one
// that the server refuses is replaced, and so is one that trusts a signing key the server no longer has. note says what
// was done, and is empty when nothing was. With ErrNotChecked, the credential is kept and returned as well.
func Enrol(ctx context.Context, o EnrolOptions) (state *LocalState, note string, err error) {
	state, err = LoadState(o.StateFile)
	if err == nil {
		if o.Token == "" {
			return state, "", nil
		}
		server := strings.TrimRight(cmp.Or(o.ServerURL, state.ServerURL), "/")
		client, err := NewClientWithTLS(server, state.AgentToken, o.CACertFile, o.PinSHA256)
		if err != nil {
			return nil, "", err
		}
		status, err := client.Enrolment(ctx)
		if err == nil {
			// A proxy can answer for the server, and what it says must not look like a new signing key.
			if _, keyErr := protocol.DecodePublicKeyBase64(status.SigningPublicKeyB64); keyErr != nil || status.DeviceID != state.DeviceID {
				err = errors.New("the answer did not come from a Numbat server that knows this endpoint")
			}
		}
		switch {
		case err == nil && (status.SigningPublicKeyB64 == state.SigningPublicKeyB64 ||
			protocol.VerifyKeyContinuity(state.SigningPublicKeyB64, status.SigningPublicKeyB64, status.KeyEndorsements) == nil):
			if server == strings.TrimRight(state.ServerURL, "/") {
				return state, "", nil
			}
			state.ServerURL = server
			return state, "this endpoint now reports to " + server, SaveState(o.StateFile, state)
		case err != nil && !Refused(err):
			// It could not be asked, so there is no reason to give up a credential that may be good.
			return state, "", fmt.Errorf("%w with %s: %w", ErrNotChecked, server, err)
		}
		o.ServerURL = server
	}
	if o.ServerURL == "" || o.Token == "" {
		return nil, "", ErrNotEnrolled
	}

	client, err := NewClientWithTLS(o.ServerURL, "", o.CACertFile, o.PinSHA256)
	if err != nil {
		return nil, "", err
	}
	hostname, _ := os.Hostname()
	resp, err := client.Enrol(ctx, protocol.EnrolRequest{
		ProtocolVersion: protocol.ProtocolVersion,
		EnrolmentToken:  o.Token,
		Hostname:        hostname,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		AgentVersion:    AgentVersion,
		AutoHealOptIn:   o.AllowAutoHeal,
		RequestedRing:   protocol.RolloutRing(o.Ring),
	})
	if err != nil {
		return nil, "", fmt.Errorf("agent enrolment failed: %w", err)
	}
	if _, err := protocol.DecodePublicKeyBase64(resp.SigningPublicKeyB64); err != nil || resp.DeviceID == "" || resp.AgentToken == "" {
		return nil, "", fmt.Errorf("agent enrolment failed: the answer from %s did not come from a Numbat server", o.ServerURL)
	}
	// Results for the earlier enrolment mean nothing to this one.
	_ = os.Remove(filepath.Join(filepath.Dir(o.StateFile), "unsent-results.json"))
	state = &LocalState{
		ServerURL:           o.ServerURL,
		DeviceID:            resp.DeviceID,
		AgentToken:          resp.AgentToken,
		SigningPublicKeyB64: resp.SigningPublicKeyB64,
		AssignedRing:        resp.AssignedRing,
		PollIntervalSeconds: resp.PollIntervalSeconds,
		EnrolledAt:          time.Now().UTC(),
	}
	if err := SaveState(o.StateFile, state); err != nil {
		return nil, "", fmt.Errorf("persist agent state: %w", err)
	}
	return state, fmt.Sprintf("enrolled device %s in ring %s (auto_heal_opt_in=%v)", state.DeviceID, state.AssignedRing, o.AllowAutoHeal), nil
}
