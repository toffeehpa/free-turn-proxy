package vkauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	neturl "net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/toffeehpa/free-turn-proxy/internal/provider/vk/internal/browserprofile"
	"github.com/toffeehpa/free-turn-proxy/internal/provider/vk/internal/personanet"
	"github.com/toffeehpa/free-turn-proxy/internal/statedir"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
)

// GuestStateFile - имя файла с гостем VK Teams рядом с client_config.json.
const GuestStateFile = "vkteams_guest.json"

const (
	teamsAppKey = "CIAPPDKGDIHBABABA"
	teamsWIMKey = "ic1zmlWFTdkiTnkL"
)

// teamsGuest переиспользуется между запусками: частая регистрация гостей
// ограничивает IP.
type teamsGuest struct {
	Token  string `json:"token"`
	SN     string `json:"sn"`
	Device string `json:"device"`
}

type teamsError struct {
	stage  string
	detail string
}

func (e *teamsError) Error() string { return "vkteams " + e.stage + ": " + e.detail }

type guestStore struct {
	paths []string
}

func (s guestStore) load() *teamsGuest {
	for _, b := range statedir.ReadEach(s.paths) {
		var g teamsGuest
		if json.Unmarshal(b, &g) == nil && g.Token != "" && g.SN != "" && g.Device != "" {
			return &g
		}
	}
	return nil
}

func (s guestStore) save(g *teamsGuest) bool {
	if len(s.paths) == 0 {
		return false
	}
	b, err := json.Marshal(g)
	if err != nil {
		return false
	}
	return statedir.WriteFirst(s.paths, b)
}

// fetchTeams получает TURN из звонка гостя VK Teams: по ссылке гость входит
// в звонок (он должен быть типа VK Teams, как у sfubridge), без неё начинает свой.
func (c *Client) fetchTeams(ctx context.Context, link string, streamID int) (string, string, []string, error) {
	if time.Now().Unix() < c.lockout.Load() {
		return "", "", nil, fmt.Errorf("%w: %w", ErrCaptchaWaitRequired, ErrLockoutActive)
	}
	profile := c.currentPersona()
	httpClient, err := personanet.NewClient(profile, c.dialer, personanet.NewCookieJar(), personanet.NoFollowRedirects())
	if err != nil {
		return "", "", nil, fmt.Errorf("failed to initialize tls_client: %w", err)
	}

	saved := c.guest != nil
	if !saved {
		c.guest = c.guests.load()
		saved = c.guest != nil
	}
	if !saved {
		if err = c.registerGuest(ctx, httpClient, profile, streamID); err != nil {
			return "", "", nil, err
		}
	}

	user, pass, addrs, err := c.teamsCall(ctx, httpClient, profile, link, streamID)
	var apiErr *teamsError
	if err != nil && saved && errors.As(err, &apiErr) && apiErr.stage != "call" {
		c.log.Warnf("[STREAM %d] [VK Teams] Saved guest rejected (%v), registering a new one", streamID, err)
		if err = c.registerGuest(ctx, httpClient, profile, streamID); err != nil {
			return "", "", nil, err
		}
		user, pass, addrs, err = c.teamsCall(ctx, httpClient, profile, link, streamID)
	}
	return user, pass, addrs, err
}

func (c *Client) registerGuest(ctx context.Context, httpClient tlsclient.HttpClient, profile browserprofile.Profile, streamID int) error {
	resp, err := c.teamsJSON(ctx, httpClient, profile, "guest", "rapi/auth/guest", map[string]any{
		"reqId":  uuid.NewString(),
		"params": map[string]any{"name": "Guest", "scopes": []string{"calls/probe"}},
	}, "")
	if err != nil {
		return err
	}
	results, _ := resp["results"].(map[string]any)
	g := &teamsGuest{Device: uuid.NewString()}
	g.Token, _ = results["token"].(string)
	g.SN, _ = results["sn"].(string)
	if g.Token == "" || g.SN == "" {
		return &teamsError{"guest", "missing token or sn"}
	}
	c.guest = g
	if !c.guests.save(g) && len(c.guests.paths) > 0 {
		c.log.Warnf("[STREAM %d] [VK Teams] Guest not persisted (%v) - a new one is registered after restart", streamID, c.guests.paths)
	}
	c.log.Infof("[STREAM %d] [VK Teams] Guest registered", streamID)
	return nil
}

func (c *Client) teamsCall(ctx context.Context, httpClient tlsclient.HttpClient, profile browserprofile.Profile, link string, streamID int) (string, string, []string, error) {
	g := c.guest
	resp, err := c.teamsRequest(ctx, httpClient, profile, "session", teamsAPI+"wim/aim/startSession",
		"application/x-www-form-urlencoded", neturl.Values{
			"ts":             {strconv.FormatInt(time.Now().Unix(), 10)},
			"a":              {g.Token},
			"userSn":         {g.SN},
			"k":              {teamsWIMKey},
			"view":           {"online"},
			"clientName":     {"webVKTeams"},
			"language":       {"en-US"},
			"deviceId":       {g.Device},
			"sessionTimeout": {"2592000"},
			"assertCaps":     {"094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000"},
			"events":         {"myInfo,presence,webrtcMsg"},
		}.Encode(), "")
	if err != nil {
		return "", "", nil, err
	}
	response, _ := resp["response"].(map[string]any)
	data, _ := response["data"].(map[string]any)
	aim, _ := data["aimsid"].(string)
	if aim == "" {
		return "", "", nil, &teamsError{"session", "missing aimsid"}
	}

	resp, err = c.teamsJSON(ctx, httpClient, profile, "token", "rapi/okcalls/getAuthToken",
		map[string]any{"reqId": uuid.NewString(), "aimsid": aim}, aim)
	if err != nil {
		return "", "", nil, err
	}
	results, _ := resp["results"].(map[string]any)
	callToken, _ := results["token"].(string)
	if callToken == "" {
		return "", "", nil, &teamsError{"token", "missing token"}
	}

	sessionData, err := json.Marshal(map[string]any{
		"version":        3,
		"device_id":      g.Device,
		"client_version": "1.1",
		"client_type":    "SDK_JS",
		"auth_token":     callToken,
	})
	if err != nil {
		return "", "", nil, err
	}
	resp, err = c.teamsRequest(ctx, httpClient, profile, "login", callsBase+"/fb.do",
		"application/x-www-form-urlencoded", neturl.Values{
			"method":          {"auth.anonymLogin"},
			"application_key": {teamsAppKey},
			"format":          {"JSON"},
			"session_data":    {string(sessionData)},
		}.Encode(), "")
	if err != nil {
		return "", "", nil, err
	}
	sessionKey, _ := resp["session_key"].(string)
	if sessionKey == "" {
		return "", "", nil, &teamsError{"login", "missing session_key"}
	}

	form := neturl.Values{
		"method":          {"vchat.startConversation"},
		"application_key": {teamsAppKey},
		"format":          {"JSON"},
		"session_key":     {sessionKey},
		"anonymToken":     {callToken},
		"conversationId":  {uuid.NewString()},
		"isVideo":         {"false"},
		"protocolVersion": {"6"},
		"createJoinLink":  {"true"},
	}
	if link != "" {
		form = neturl.Values{
			"method":          {"vchat.joinConversationByLink"},
			"application_key": {teamsAppKey},
			"format":          {"JSON"},
			"session_key":     {sessionKey},
			"anonymToken":     {callToken},
			"joinLink":        {link},
			"isVideo":         {"false"},
			"protocolVersion": {"5"},
		}
	}
	resp, err = c.teamsRequest(ctx, httpClient, profile, "call", callsBase+"/fb.do",
		"application/x-www-form-urlencoded", form.Encode(), "")
	if err != nil {
		return "", "", nil, err
	}
	return c.parseTeamsTURN(resp, streamID)
}

func (c *Client) parseTeamsTURN(resp map[string]any, streamID int) (string, string, []string, error) {
	ts, _ := resp["turn_server"].(map[string]any)
	user, _ := ts["username"].(string)
	pass, _ := ts["credential"].(string)
	urls, _ := ts["urls"].([]any)
	if user == "" || pass == "" {
		return "", "", nil, &teamsError{"call", "missing turn_server"}
	}
	var addrs []string
	for _, u := range urls {
		s, ok := u.(string)
		if !ok {
			continue
		}
		c.log.Debugf("[STREAM %d] [VK Teams] TURN url %s", streamID, s)
		addrs = append(addrs, strings.TrimPrefix(strings.TrimPrefix(strings.Split(s, "?")[0], "turn:"), "turns:"))
	}
	if len(addrs) == 0 {
		return "", "", nil, &teamsError{"call", "no TURN addresses"}
	}
	return user, pass, addrs, nil
}

func (c *Client) teamsJSON(ctx context.Context, httpClient tlsclient.HttpClient, profile browserprofile.Profile, stage, path string, body map[string]any, aim string) (map[string]any, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return c.teamsRequest(ctx, httpClient, profile, stage, teamsAPI+path, "application/json", string(b), aim)
}

func (c *Client) teamsRequest(ctx context.Context, httpClient tlsclient.HttpClient, profile browserprofile.Profile, stage, url, contentType, data, aim string) (map[string]any, error) {
	req, err := fhttp.NewRequestWithContext(ctx, fhttp.MethodPost, url, bytes.NewBufferString(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Origin", "https://myteam.mail.ru")
	req.Header.Set("Referer", "https://myteam.mail.ru/")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	if aim != "" {
		req.Header.Set("X-Teams-Aimsid", aim)
	}
	browserprofile.ApplyFhttp(req, profile)

	httpResp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := httpResp.Body.Close(); closeErr != nil {
			c.log.Warnf("[VK Teams] close response body: %s", closeErr)
		}
	}()
	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, err
	}
	var resp map[string]any
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, &teamsError{stage, fmt.Sprintf("HTTP %d", httpResp.StatusCode)}
	}
	return resp, teamsStatus(stage, resp)
}

// teamsStatus разбирает ошибки трёх конвертов: RAPI (status.code 20000 при
// успехе), WIM (response.statusCode 200) и бэкенда звонков (error_code).
func teamsStatus(stage string, resp map[string]any) error {
	if status, ok := resp["status"].(map[string]any); ok {
		if code, _ := status["code"].(float64); code != 0 && code != 20000 {
			return &teamsError{stage, fmt.Sprintf("status %d", int(code))}
		}
	}
	if response, ok := resp["response"].(map[string]any); ok {
		if code, _ := response["statusCode"].(float64); code != 0 && code != 200 {
			return &teamsError{stage, fmt.Sprintf("statusCode %d", int(code))}
		}
	}
	if code, ok := resp["error_code"].(float64); ok {
		msg, _ := resp["error_msg"].(string)
		return &teamsError{stage, fmt.Sprintf("error_code %d: %s", int(code), msg)}
	}
	return nil
}
