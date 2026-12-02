package v1host

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
)

// Exchange is one public JSON-RPC request and its response over loopback
// HTTP. Request and Response are the exact bytes on the wire (assertions
// use them; evidence stores redacted copies). Result, Error, ErrorCode and
// Replayed are parsed from Response; Replayed is the top-level
// "_meta":{"replayed":true} member, never a field inside result.
type Exchange struct {
	Cell, Step, Method, ID, Role string
	HTTPStatus                   int
	Request, Response            []byte
	Result                       json.RawMessage
	Error                        *wire.Error
	ErrorCode                    string
	Replayed                     bool
	Started                      time.Time
	Elapsed                      time.Duration
}

// replayMarker is the member the dispatcher appends to a replayed response
// envelope, just before its closing brace (internal/server/rpc response).
const replayMarker = `,"_meta":{"replayed":true}`

// envelope is the top level of a JSON-RPC response. Error stays raw so an
// unexpected error shape never hides the envelope itself.
type envelope struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
	Meta   *struct {
		Replayed bool `json:"replayed"`
	} `json:"_meta"`
}

func (e envelope) replayed() bool { return e.Meta != nil && e.Meta.Replayed }

func decodeEnvelope(response []byte) (envelope, error) {
	var e envelope
	if err := json.Unmarshal(response, &e); err != nil {
		return envelope{}, err
	}
	if string(e.Error) == "null" {
		e.Error = nil
	}
	return e, nil
}

// withReplayMarker returns original with the replay marker inserted before
// its final closing brace, keeping any trailing whitespace.
func withReplayMarker(original []byte) ([]byte, bool) {
	body := bytes.TrimRight(original, " \t\r\n")
	if len(body) == 0 || body[len(body)-1] != '}' {
		return nil, false
	}
	out := make([]byte, 0, len(original)+len(replayMarker))
	out = append(out, body[:len(body)-1]...)
	out = append(out, replayMarker...)
	out = append(out, '}')
	return append(out, original[len(body):]...), true
}
