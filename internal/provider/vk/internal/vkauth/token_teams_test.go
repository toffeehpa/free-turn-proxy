package vkauth

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
)

func TestTeamsStatus(t *testing.T) {
	t.Parallel()

	cases := []struct {
		resp    map[string]any
		wantErr bool
	}{
		{map[string]any{"status": map[string]any{"code": float64(20000)}}, false},
		{map[string]any{"status": map[string]any{"code": float64(40100)}}, true},
		{map[string]any{"response": map[string]any{"statusCode": float64(200)}}, false},
		{map[string]any{"response": map[string]any{"statusCode": float64(401)}}, true},
		{map[string]any{"error_code": float64(102), "error_msg": "PARAM_SESSION_EXPIRED"}, true},
		{map[string]any{"session_key": "k"}, false},
	}
	for _, tc := range cases {
		err := teamsStatus("stage", tc.resp)
		var apiErr *teamsError
		if (err != nil) != tc.wantErr || (err != nil && !errors.As(err, &apiErr)) {
			t.Errorf("teamsStatus(%v) = %v, wantErr %v", tc.resp, err, tc.wantErr)
		}
	}
}

func TestParseTeamsTURN(t *testing.T) {
	t.Parallel()

	c := New(Config{})
	user, pass, addrs, err := c.parseTeamsTURN(map[string]any{"turn_server": map[string]any{
		"username":   "u",
		"credential": "p",
		"urls":       []any{"turn:95.163.34.188:19302?transport=udp", "turns:90.156.234.249:19302"},
	}}, 1)
	if err != nil || user != "u" || pass != "p" {
		t.Fatalf("parseTeamsTURN() = %q, %q, %v", user, pass, err)
	}
	if want := []string{"95.163.34.188:19302", "90.156.234.249:19302"}; !reflect.DeepEqual(addrs, want) {
		t.Fatalf("addrs = %v, want %v", addrs, want)
	}
	if _, _, _, err = c.parseTeamsTURN(map[string]any{}, 1); err == nil {
		t.Fatal("parseTeamsTURN(empty) error = nil")
	}
}

func TestGuestStoreRoundTrip(t *testing.T) {
	t.Parallel()

	s := guestStore{paths: []string{filepath.Join(t.TempDir(), GuestStateFile)}}
	if g := s.load(); g != nil {
		t.Fatalf("load() on empty dir = %v", g)
	}
	want := &teamsGuest{Token: "t", SN: "sn", Device: "d"}
	if !s.save(want) {
		t.Fatal("save() = false")
	}
	if got := s.load(); !reflect.DeepEqual(got, want) {
		t.Fatalf("load() = %v, want %v", got, want)
	}
}
