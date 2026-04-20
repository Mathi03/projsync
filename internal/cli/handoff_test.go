package cli

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestHandoffMarker_MarshalUnmarshal confirms the on-wire shape of the
// HANDOFF.json.age payload survives a round trip through json.Marshal
// + json.Unmarshal. The timestamp comparison uses Equal (not ==) so a
// monotonic-clock stripped value still matches.
func TestHandoffMarker_MarshalUnmarshal(t *testing.T) {
	orig := HandoffMarker{
		Device:     "laptop-linux",
		Timestamp:  time.Date(2026, 4, 19, 17, 30, 0, 0, time.UTC),
		SnapshotID: "2026-04-19T17:30:00-laptop-linux",
		Clean:      true,
	}

	data, err := json.Marshal(orig)
	require.NoError(t, err)
	require.Contains(t, string(data), `"clean":true`)
	require.Contains(t, string(data), `"device":"laptop-linux"`)

	var got HandoffMarker
	require.NoError(t, json.Unmarshal(data, &got))

	require.Equal(t, orig.Device, got.Device)
	require.Equal(t, orig.SnapshotID, got.SnapshotID)
	require.Equal(t, orig.Clean, got.Clean)
	require.True(t, orig.Timestamp.Equal(got.Timestamp),
		"timestamp must round-trip; got %s want %s", got.Timestamp, orig.Timestamp)
}
