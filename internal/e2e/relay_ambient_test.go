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
	if err := json.Unmarshal(data, &out); err != nil || len(out.Errors) != 0 || out.Data[field] == nil {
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
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("events stream through relay: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test response cleanup.
	frames := make(chan string, 8)
	go func() {
		defer close(frames)
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if line := sc.Text(); strings.Contains(line, `"slides":true`) {
				frames <- line
			}
		}
	}()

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

	for want := 1; want <= 2; want++ {
		select {
		case frame, ok := <-frames:
			if !ok {
				t.Fatalf("events stream closed after %d slide frames", want-1)
			}
			if !strings.Contains(frame, id) {
				t.Fatalf("slide frame %d names another group: %s", want, frame)
			}
		case <-ctx.Done():
			t.Fatalf("slide frame %d never crossed the relay", want)
		}
	}
}
