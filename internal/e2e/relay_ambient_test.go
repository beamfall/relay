package e2e_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// relayGraphQL posts one GraphQL body through the relay as the E2E device and
// returns the named field of the result.
func relayGraphQL(t *testing.T, ctx context.Context, client *http.Client, publicHost, body, field string) json.RawMessage {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+publicHost+"/api/graphql", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	authorizeRelayE2EDevice(req)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("graphql %s through relay: %v", field, err)
	}
	data, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Data   map[string]json.RawMessage `json:"data"`
		Errors []json.RawMessage          `json:"errors"`
	}
	if err := json.Unmarshal(data, &out); err != nil || resp.StatusCode != http.StatusOK || len(out.Errors) != 0 || out.Data[field] == nil || string(out.Data[field]) == "null" {
		t.Fatalf("graphql %s status %d: %s (%v)", field, resp.StatusCode, data, err)
	}
	return out.Data[field]
}

// assertAmbientRemoteOverRelay drives the CORE-2990 Ambient remote through the
// relay alone: it forms and joins a group, starts a slide timeline, skips with
// a remote slideAction and reads both slide frames off the events stream.
func assertAmbientRemoteOverRelay(t *testing.T, ctx context.Context, client *http.Client, publicHost string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+publicHost+"/api/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	authorizeRelayE2EDevice(req)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("events stream through relay: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test response cleanup.
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("events stream status = %d, want 200", resp.StatusCode)
	}

	var group struct {
		GroupID string `json:"groupID"`
	}
	formed := relayGraphQL(t, ctx, client, publicHost, `{"query":"mutation { formGroup { groupID } }"}`, "formGroup")
	if err := json.Unmarshal(formed, &group); err != nil || group.GroupID == "" {
		t.Fatalf("formGroup = %s (%v)", formed, err)
	}
	id := group.GroupID
	relayGraphQL(t, ctx, client, publicHost, `{"query":"mutation J($groupID: String!, $clockOffsetMS: Int!, $renderLatencyMS: Int!){ joinGroup(groupID:$groupID, clockOffsetMS:$clockOffsetMS, renderLatencyMS:$renderLatencyMS){ groupID } }",`+
		`"variables":{"groupID":"`+id+`","clockOffsetMS":0,"renderLatencyMS":0}}`, "joinGroup")
	relayGraphQL(t, ctx, client, publicHost, `{"query":"mutation T($groupID: String!, $item: String!){ transitionGroup(groupID:$groupID, item:$item){ groupID } }",`+
		`"variables":{"groupID":"`+id+`","item":"media-alpha","slideIndex":0,"intervalMS":60000,"fadeMS":1000,"slideItems":["media-alpha","media-archive"]}}`, "transitionGroup")
	relayGraphQL(t, ctx, client, publicHost, `{"query":"mutation S($groupID: String!, $slideAction: String!){ transitionGroup(groupID:$groupID, slideAction:$slideAction){ groupID item presentAtMS } }",`+
		`"variables":{"groupID":"`+id+`","slideAction":"next"}}`, "transitionGroup")

	// Read the two transitions in order. The request deadline also bounds a
	// blocked stream read, so no background reader can outlive the test.
	sc := bufio.NewScanner(resp.Body)
	for index, item := range []string{"media-alpha", "media-archive"} {
		for {
			if !sc.Scan() {
				t.Fatalf("stream ended waiting for slide %d: %v", index, sc.Err())
			}
			data, ok := strings.CutPrefix(sc.Text(), "data: ")
			if !ok {
				continue
			}
			var event struct {
				Payload struct {
					Slides     bool
					GroupID    string
					SlideIndex int
					Item       string
				}
			}
			if err := json.Unmarshal([]byte(data), &event); err != nil {
				t.Fatal(err)
			}
			frame := event.Payload
			if !frame.Slides {
				continue
			}
			if frame.GroupID != id || frame.SlideIndex != index || frame.Item != item {
				t.Fatalf("slide %d = %+v, want group %s item %s", index, frame, id, item)
			}
			break
		}
	}
}
