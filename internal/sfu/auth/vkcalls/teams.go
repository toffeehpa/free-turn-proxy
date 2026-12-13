package vkcalls

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/toffeehpa/free-turn-proxy/internal/sfu/auth"
	"github.com/toffeehpa/free-turn-proxy/internal/sfu/protect"
)

// VK closed anonymous entry to VK calls (error 960); a VK Teams guest may
// still start a call and join one by link, but only a call of the VK Teams
// type (join.client_type_mismatched otherwise).
const (
	teamsProdBase  = "https://u.myteam.vmailru.net/api/v149/"
	teamsOrigin    = "https://myteam.mail.ru"
	teamsAppKey    = "CIAPPDKGDIHBABABA"
	teamsWIMKey    = "ic1zmlWFTdkiTnkL"
	stageTeams     = "teams.guest"
	stageStart     = "vchat.startConversation"
	teamsAssertCap = "094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000"
)

func (p Provider) teamsBase() string {
	if p.TeamsBase != "" {
		return p.TeamsBase
	}
	return teamsProdBase
}

// teamsGuest registers a throwaway VK Teams guest and returns its calls
// token and the SDK session key the calls backend issued for it.
func (p Provider) teamsGuest(ctx context.Context, client *http.Client) (string, string, error) {
	deviceID := randomUUID()
	var guest struct {
		Results struct {
			Token string `json:"token"`
			SN    string `json:"sn"`
		} `json:"results"`
	}
	if err := p.teamsJSON(ctx, client, "rapi/auth/guest", map[string]any{
		"reqId":  randomUUID(),
		"params": map[string]any{"name": "Guest", "scopes": []string{"calls/probe"}},
	}, "", &guest); err != nil {
		return "", "", err
	}
	if guest.Results.Token == "" || guest.Results.SN == "" {
		return "", "", &GuestAPIError{Stage: stageTeams, Kind: "missing_guest"}
	}

	var session struct {
		Response struct {
			Data struct {
				AimSID string `json:"aimsid"`
			} `json:"data"`
		} `json:"response"`
	}
	form := url.Values{
		"ts": {strconv.FormatInt(time.Now().Unix(), 10)}, "a": {guest.Results.Token},
		"userSn": {guest.Results.SN}, "k": {teamsWIMKey}, "view": {"online"},
		"clientName": {"webVKTeams"}, "language": {"en-US"}, "deviceId": {deviceID},
		"sessionTimeout": {"2592000"}, "assertCaps": {teamsAssertCap}, "events": {"myInfo,presence,webrtcMsg"},
	}
	if err := p.teamsDo(ctx, client, p.teamsBase()+"wim/aim/startSession",
		"application/x-www-form-urlencoded", []byte(form.Encode()), "", &session); err != nil {
		return "", "", err
	}
	aim := session.Response.Data.AimSID
	if aim == "" {
		return "", "", &GuestAPIError{Stage: stageTeams, Kind: "missing_session"}
	}

	var issued struct {
		Results struct {
			Token string `json:"token"`
		} `json:"results"`
	}
	if err := p.teamsJSON(ctx, client, "rapi/okcalls/getAuthToken",
		map[string]any{"reqId": randomUUID(), "aimsid": aim}, aim, &issued); err != nil {
		return "", "", err
	}
	if issued.Results.Token == "" {
		return "", "", &GuestAPIError{Stage: stageTeams, Kind: "missing_token"}
	}

	sessionData, err := json.Marshal(map[string]any{
		"version": 3, fieldDeviceID: deviceID, "client_version": "1.1",
		"client_type": "SDK_JS", "auth_token": issued.Results.Token,
	})
	if err != nil {
		return "", "", fmt.Errorf("vkcalls: session data: %w", err)
	}
	var login sdkSession
	if err := p.teamsFB(ctx, client, stageLogin, url.Values{"session_data": {string(sessionData)}}, &login); err != nil {
		return "", "", err
	}
	if login.SessionKey == "" {
		return "", "", &GuestAPIError{Stage: stageLogin, Kind: "missing_session_key"}
	}
	return issued.Results.Token, login.SessionKey, nil
}

// issueTeams joins link as a VK Teams guest.
func (p Provider) issueTeams(ctx context.Context, client *http.Client, link string) (joinResponse, error) {
	var join joinResponse
	token, sessionKey, err := p.teamsGuest(ctx, client)
	if err != nil {
		return join, err
	}
	err = p.teamsFB(ctx, client, stageJoin, url.Values{
		"joinLink": {linkID(link)}, "isVideo": {strTrue}, "protocolVersion": {"5"},
		"anonymToken": {token}, "session_key": {sessionKey},
	}, &join)
	return join, err
}

// CreateGuestRoom starts a VK Teams call as a guest and returns its join
// link. The call outlives the guest: the bridge and clients join it later.
func (p Provider) CreateGuestRoom(ctx context.Context, cfg auth.Config) (string, error) {
	client := protect.NewHTTPClient(cfg.Resolver)
	ctx, cancel := context.WithTimeout(ctx, requestWait)
	defer cancel()
	token, sessionKey, err := p.teamsGuest(ctx, client)
	if err != nil {
		return "", err
	}
	var started struct {
		JoinLink string `json:"join_link"`
	}
	if err := p.teamsFB(ctx, client, stageStart, url.Values{
		"conversationId": {randomUUID()}, "isVideo": {strTrue}, "protocolVersion": {"6"},
		"createJoinLink": {strTrue}, "anonymToken": {token}, "session_key": {sessionKey},
	}, &started); err != nil {
		return "", err
	}
	if started.JoinLink == "" {
		return "", &GuestAPIError{Stage: stageStart, Kind: "missing_join_link"}
	}
	return "https://vk.ru/call/join/" + started.JoinLink, nil
}

func (p Provider) teamsJSON(ctx context.Context, client *http.Client, path string, body any, aim string, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("vkcalls: %s body: %w", path, err)
	}
	return p.teamsDo(ctx, client, p.teamsBase()+path, "application/json", raw, aim, out)
}

func (p Provider) teamsFB(ctx context.Context, client *http.Client, method string, params url.Values, out any) error {
	params.Set("method", method)
	params.Set("format", "JSON")
	params.Set("application_key", teamsAppKey)
	return p.teamsDo(ctx, client, p.fbBase()+"/fb.do", "application/x-www-form-urlencoded",
		[]byte(params.Encode()), "", out)
}

func (p Provider) teamsDo(ctx context.Context, client *http.Client, endpoint, contentType string, body []byte, aim string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("vkcalls: build request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Origin", teamsOrigin)
	req.Header.Set("Referer", teamsOrigin+"/")
	if aim != "" {
		req.Header.Set("X-Teams-Aimsid", aim)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("vkcalls: do: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, requestLimit))
	if err != nil {
		return fmt.Errorf("vkcalls: read body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		//nolint:err113 // the redacted body only rides inside the error text
		return fmt.Errorf("vkcalls: http %d: %.200s", resp.StatusCode, redact(raw))
	}
	// Three envelopes: RAPI status.code 20000, WIM statusCode 200 and the
	// calls backend's top-level error_code.
	var envelope struct {
		Status *struct {
			Code int `json:"code"`
		} `json:"status"`
		Response *struct {
			StatusCode int `json:"statusCode"`
		} `json:"response"`
		ErrorCode int    `json:"error_code"`
		ErrorMsg  string `json:"error_msg"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return &GuestAPIError{Stage: endpoint, Kind: "invalid_json"}
	}
	switch {
	case envelope.ErrorCode != 0:
		return &GuestAPIError{Stage: endpoint, Code: envelope.ErrorCode, Kind: envelope.ErrorMsg}
	case envelope.Status != nil && envelope.Status.Code != 0 && envelope.Status.Code != 20000:
		return &GuestAPIError{Stage: endpoint, Code: envelope.Status.Code, Kind: "status"}
	case envelope.Response != nil && envelope.Response.StatusCode != 0 && envelope.Response.StatusCode != 200:
		return &GuestAPIError{Stage: endpoint, Code: envelope.Response.StatusCode, Kind: "status"}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return &GuestAPIError{Stage: endpoint, Kind: "invalid_json"}
	}
	return nil
}

func randomUUID() string {
	b, _ := hex.DecodeString(randomToken(16))
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
