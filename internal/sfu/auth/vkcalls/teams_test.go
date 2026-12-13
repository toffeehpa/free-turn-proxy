package vkcalls

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/toffeehpa/free-turn-proxy/internal/sfu/auth"
)

func newFakeTeams(t *testing.T, f *fakeVK) *httptest.Server {
	t.Helper()
	teams := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.steps = append(f.steps, strings.TrimPrefix(r.URL.Path, "/"))
		switch r.URL.Path {
		case "/rapi/auth/guest":
			writeJSON(w, map[string]any{"status": map[string]any{"code": 20000},
				"results": map[string]any{"token": "gt", "sn": "sn"}})
		case "/wim/aim/startSession":
			writeJSON(w, map[string]any{"response": map[string]any{"statusCode": 200,
				"data": map[string]any{"aimsid": "aim"}}})
		case "/rapi/okcalls/getAuthToken":
			writeJSON(w, map[string]any{"status": map[string]any{"code": 20000},
				"results": map[string]any{"token": "ct"}})
		default:
			writeJSON(w, map[string]any{"status": map[string]any{"code": 40400}})
		}
	}))
	t.Cleanup(teams.Close)
	return teams
}

func TestIssueTeamsGuest(t *testing.T) {
	f := newFakeVK(t)
	f.fbFn = func(method string, form map[string]string) any {
		if form["application_key"] != teamsAppKey {
			return map[string]any{"error_code": 101, "error_msg": "PARAM_API_KEY"}
		}
		return defaultFBAnswer(method)
	}
	p := Provider{APIBase: f.api.URL, FBBase: f.fb.URL, TeamsBase: newFakeTeams(t, f).URL + "/"}
	creds, err := p.Issue(context.Background(), auth.Config{RoomURL: testRoom})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"rapi/auth/guest", "wim/aim/startSession", "rapi/okcalls/getAuthToken",
		"auth.anonymLogin", "vchat.joinConversationByLink"}
	if strings.Join(f.steps, ",") != strings.Join(want, ",") {
		t.Fatalf("chain order %v, want %v", f.steps, want)
	}
	if creds.Token != "join-token" {
		t.Fatalf("token %q", creds.Token)
	}
}

func TestIssueTeamsBackendError(t *testing.T) {
	f := newFakeVK(t)
	f.fbFn = func(method string, _ map[string]string) any {
		if method == stageJoin {
			return map[string]any{"error_code": 1114, "error_msg": "join.client_type_mismatched"}
		}
		return defaultFBAnswer(method)
	}
	p := Provider{APIBase: f.api.URL, FBBase: f.fb.URL, TeamsBase: newFakeTeams(t, f).URL + "/"}
	if _, err := p.Issue(context.Background(), auth.Config{RoomURL: testRoom}); err == nil ||
		!strings.Contains(err.Error(), "1114") {
		t.Fatalf("Issue() error = %v, want 1114", err)
	}
}
