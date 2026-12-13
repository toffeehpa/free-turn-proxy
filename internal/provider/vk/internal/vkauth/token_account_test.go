package vkauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeVKBackend struct {
	mu        sync.Mutex
	steps     []string
	guestDown bool
}

func (f *fakeVKBackend) step(s string) {
	f.mu.Lock()
	f.steps = append(f.steps, s)
	f.mu.Unlock()
}

func (f *fakeVKBackend) serve(t *testing.T) *httptest.Server {
	t.Helper()
	write := func(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch {
		case r.URL.Path == "/teams/rapi/auth/guest":
			f.step("guest")
			if f.guestDown {
				write(w, map[string]any{"status": map[string]any{"code": 40300}})
				return
			}
			write(w, map[string]any{"status": map[string]any{"code": 20000}, "results": map[string]any{"token": "gt", "sn": "sn"}})
		case r.URL.Query().Get("act") == "web_token":
			f.step("web_token")
			if !strings.Contains(r.Header.Get("Cookie"), "remixsid=fresh") {
				write(w, map[string]any{"type": "error"})
				return
			}
			write(w, map[string]any{"type": "okay", "data": map[string]any{
				"access_token": "at", "user_id": 42, "expires": time.Now().Add(time.Hour).Unix()}})
		case r.URL.Query().Get("role") == "fast_return":
			f.step("refresh")
			if c, err := r.Cookie("p"); err == nil && c.Value == "good-p" {
				http.SetCookie(w, &http.Cookie{Name: "remixsid", Value: "fresh", Path: "/"})
			}
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/method/messages.getCallToken":
			f.step("getCallToken")
			if r.PostForm.Get("access_token") != "at" {
				write(w, map[string]any{"error": map[string]any{"error_code": 5, "error_msg": "User authorization failed"}})
				return
			}
			write(w, map[string]any{"response": map[string]any{"token": "ct"}})
		case r.URL.Path == "/fb.do":
			f.step(r.PostForm.Get("method"))
			switch r.PostForm.Get("method") {
			case "auth.anonymLogin":
				write(w, map[string]any{"session_key": "sk"})
			case "vchat.startConversation":
				write(w, map[string]any{"turn_server": map[string]any{
					"username": "u", "credential": "c", "urls": []string{"turn:1.2.3.4:19302?transport=udp"}}})
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func withFakeVK(t *testing.T, f *fakeVKBackend) {
	t.Helper()
	srv := f.serve(t)
	saved := [4]string{teamsAPI, callsBase, accountLoginBase, accountAPIBase}
	teamsAPI, callsBase, accountLoginBase, accountAPIBase = srv.URL+"/teams/", srv.URL, srv.URL, srv.URL
	t.Cleanup(func() { teamsAPI, callsBase, accountLoginBase, accountAPIBase = saved[0], saved[1], saved[2], saved[3] })
}

func TestRelayFallsBackToAccount(t *testing.T) {
	f := &fakeVKBackend{guestDown: true}
	withFakeVK(t, f)
	c := New(Config{Teams: true, Accounts: []Account{{Cookie: "good-p", RemixSID: "stale"}}})
	user, pass, addrs, err := c.fetchRelay(context.Background(), "", 1)
	if err != nil {
		t.Fatal(err)
	}
	if user != "u" || pass != "c" || len(addrs) != 1 || addrs[0] != "1.2.3.4:19302" {
		t.Fatalf("creds = %q %q %v", user, pass, addrs)
	}
	want := "guest,web_token,refresh,web_token,getCallToken,auth.anonymLogin,vchat.startConversation"
	if got := strings.Join(f.steps, ","); got != want {
		t.Fatalf("steps %s, want %s", got, want)
	}
	if !c.teamsDown {
		t.Fatal("teamsDown = false after guest rejection")
	}
}

func TestRelayDeadAccountsAreFatal(t *testing.T) {
	f := &fakeVKBackend{guestDown: true}
	withFakeVK(t, f)
	c := New(Config{Teams: true, Accounts: []Account{{Cookie: "expired-p"}}})
	_, _, _, err := c.fetchRelay(context.Background(), "", 1)
	if !errors.Is(err, ErrAccountsExhausted) || !errors.Is(err, ErrAccountDead) {
		t.Fatalf("err = %v, want ErrAccountsExhausted", err)
	}
	if !c.accounts[0].dead {
		t.Fatal("account not marked dead")
	}
}

func TestRelayWithoutAccountsKeepsGuestError(t *testing.T) {
	f := &fakeVKBackend{guestDown: true}
	withFakeVK(t, f)
	c := New(Config{Teams: true})
	_, _, _, err := c.fetchRelay(context.Background(), "", 1)
	var apiErr *teamsError
	if !errors.As(err, &apiErr) || c.teamsDown {
		t.Fatalf("err = %v, teamsDown = %v", err, c.teamsDown)
	}
}
