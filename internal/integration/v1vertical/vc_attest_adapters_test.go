package v1vertical_test

import (
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/v1attestcompose"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
)

// The attest adapters (internal/server/v1attestcompose, brief 70) are
// merged, so every cell that needs gate.attest composes them on the full
// host. The composer takes the bind's own facts and caller sources, the two
// host values v1compose.AttestParts does not carry
// (v1attestcompose.Attestation); everything else comes from AttestParts.
func init() {
	vcAttestComposer = func(config authzrpc.Config) v1compose.Attestation {
		return v1attestcompose.Attestation{Facts: config.Facts, Caller: config.Caller}.Attest
	}
}
