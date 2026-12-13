package vkauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	neturl "net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/toffeehpa/free-turn-proxy/internal/provider/vk/internal/browserprofile"
	"github.com/toffeehpa/free-turn-proxy/internal/provider/vk/internal/personanet"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
)

// Account - сессия аккаунта VK из входа в WebView. Cookie - долгоживущая p с
// login.vk.ru, RemixSID она же продлевает. UserAgent и SecChUa - персона входа:
// с другой персоной та же сессия выглядит как чужое устройство.
type Account struct {
	Cookie    string
	RemixSID  string
	UserAgent string
	SecChUa   string
}

//nolint:gochecknoglobals // тесты подменяют адреса на фейковый сервер
var (
	teamsAPI         = "https://u.myteam.vmailru.net/api/v149/"
	callsBase        = "https://calls.okcdn.ru"
	accountLoginBase = "https://login.vk.ru"
	accountAPIBase   = "https://api.vk.ru"
)

const (
	accountClientID  = "6287487"
	accountAppKey    = "CGMMEJLGDIHBABABA"
	accountTokenLife = 10 * time.Minute
)

// ErrAccountDead - сессия аккаунта не принята VK (истекла или выход): нужен
// повторный вход, следующие попытки с ней бессмысленны.
var ErrAccountDead = errors.New("vk account session rejected")

type accountState struct {
	Account
	userID  string
	token   string
	expires time.Time
	dead    bool
}

func (c *Client) accountProfile(a *accountState) browserprofile.Profile {
	p := c.currentPersona()
	if a.UserAgent == "" {
		return p
	}
	p.UserAgent = a.UserAgent
	if a.SecChUa != "" {
		p.SecChUa = a.SecChUa
	}
	if strings.Contains(a.UserAgent, "Android") {
		p.SecChUaMobile, p.SecChUaPlatform = "?1", `"Android"`
	}
	return p
}

// fetchRelay - цепочка Relay: гость Teams, затем аккаунты. Отказ VK гостю (ответ
// API, не сеть) переводит сессию на аккаунты до перезапуска.
func (c *Client) fetchRelay(ctx context.Context, link string, streamID int) (string, string, []string, error) {
	if !c.teamsDown {
		user, pass, addrs, err := c.fetchTeams(ctx, link, streamID)
		var apiErr *teamsError
		if err == nil || len(c.accounts) == 0 || !errors.As(err, &apiErr) {
			return user, pass, addrs, err
		}
		c.teamsDown = true
		c.log.Warnf("[STREAM %d] [VK Teams] Guest rejected (%v), switching to VK accounts", streamID, err)
	}
	return c.fetchAccounts(ctx, streamID)
}

// fetchAccounts начинает звонок от первого живого аккаунта; мёртвый
// помечается и уступает следующему.
func (c *Client) fetchAccounts(ctx context.Context, streamID int) (string, string, []string, error) {
	var lastErr error
	for i := range c.accounts {
		a := &c.accounts[i]
		if a.dead {
			continue
		}
		user, pass, addrs, err := c.accountCall(ctx, a, streamID)
		if err == nil {
			return user, pass, addrs, nil
		}
		if !errors.Is(err, ErrAccountDead) {
			return "", "", nil, err
		}
		a.dead = true
		c.log.Warnf("[STREAM %d] [VK Account] Account %d needs a new login: %v", streamID, i+1, err)
		lastErr = err
	}
	if lastErr == nil {
		return "", "", nil, ErrAccountsExhausted
	}
	return "", "", nil, fmt.Errorf("%w: %w", ErrAccountsExhausted, lastErr)
}

func (c *Client) accountCall(ctx context.Context, a *accountState, streamID int) (string, string, []string, error) {
	profile := c.accountProfile(a)
	httpClient, err := personanet.NewClient(profile, c.dialer, nil, personanet.NoFollowRedirects())
	if err != nil {
		return "", "", nil, fmt.Errorf("failed to initialize tls_client: %w", err)
	}
	if err := c.accountToken(ctx, httpClient, profile, a, streamID); err != nil {
		return "", "", nil, err
	}

	resp, err := c.accountForm(ctx, httpClient, profile, accountAPIBase+"/method/messages.getCallToken?v="+APIVersion+"&client_id="+accountClientID,
		neturl.Values{"env": {"production"}, "access_token": {a.token}}, "")
	if err != nil {
		return "", "", nil, err
	}
	response, _ := resp["response"].(map[string]any)
	callToken, _ := response["token"].(string)
	if callToken == "" {
		return "", "", nil, fmt.Errorf("getCallToken: missing token")
	}

	// Постоянный device_id на аккаунт: VK видит одно устройство, а не новое на каждый звонок.
	deviceID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(c.identity.Seed+":"+a.userID)).String()
	sessionData, err := json.Marshal(map[string]any{
		"version": 3, "device_id": deviceID, "client_version": "1.1",
		"client_type": "SDK_JS", "auth_token": callToken,
	})
	if err != nil {
		return "", "", nil, err
	}
	resp, err = c.accountForm(ctx, httpClient, profile, callsBase+"/fb.do", neturl.Values{
		"method": {"auth.anonymLogin"}, "application_key": {accountAppKey}, "format": {"JSON"},
		"session_data": {string(sessionData)},
	}, "")
	if err != nil {
		return "", "", nil, err
	}
	sessionKey, _ := resp["session_key"].(string)
	if sessionKey == "" {
		return "", "", nil, fmt.Errorf("anonymLogin: missing session_key")
	}

	payload, err := json.Marshal(map[string]any{
		"is_video": false, "with_join_link": true, "join_by_link": true,
		"community_user_id": 0, "caller_app_id": json.Number(accountClientID),
	})
	if err != nil {
		return "", "", nil, err
	}
	resp, err = c.accountForm(ctx, httpClient, profile, callsBase+"/fb.do", neturl.Values{
		"method": {"vchat.startConversation"}, "application_key": {accountAppKey}, "format": {"JSON"},
		"conversationId": {uuid.NewString()}, "isVideo": {"false"}, "protocolVersion": {"5"},
		"createJoinLink": {"true"}, "payload": {string(payload)}, "session_key": {sessionKey},
	}, "")
	if err != nil {
		return "", "", nil, err
	}
	return c.parseTeamsTURN(resp, streamID)
}

// accountToken держит access_token: сначала по сохранённому remixsid, при
// отказе - по свежему remixsid от куки p.
func (c *Client) accountToken(ctx context.Context, httpClient tlsclient.HttpClient, profile browserprofile.Profile, a *accountState, streamID int) error {
	if a.token != "" && time.Now().Before(a.expires) {
		return nil
	}
	if a.RemixSID != "" {
		if err := c.accountWebToken(ctx, httpClient, profile, a); err == nil || !errors.Is(err, ErrAccountDead) {
			return err
		}
	}
	if err := c.accountRefresh(ctx, profile, a); err != nil {
		return err
	}
	c.log.Debugf("[STREAM %d] [VK Account] Session renewed from the p cookie", streamID)
	return c.accountWebToken(ctx, httpClient, profile, a)
}

func (c *Client) accountWebToken(ctx context.Context, httpClient tlsclient.HttpClient, profile browserprofile.Profile, a *accountState) error {
	resp, err := c.accountForm(ctx, httpClient, profile, accountLoginBase+"/?act=web_token",
		neturl.Values{"version": {"1"}, "app_id": {accountClientID}},
		"p="+a.Cookie+"; remixsid="+a.RemixSID)
	if err != nil {
		return err
	}
	data, _ := resp["data"].(map[string]any)
	token, _ := data["access_token"].(string)
	if token == "" {
		return fmt.Errorf("%w: web_token without access_token", ErrAccountDead)
	}
	a.token = token
	a.userID = fmt.Sprint(data["user_id"])
	a.expires = time.Now().Add(accountTokenLife)
	if exp, ok := data["expires"].(float64); ok && exp > 0 {
		a.expires = time.Unix(int64(exp), 0).Add(-time.Minute)
	}
	return nil
}

// accountRefresh продлевает remixsid: login.vk.ru с куки p уводит редиректами
// на vk.ru, где выставляется новая сессия.
func (c *Client) accountRefresh(ctx context.Context, profile browserprofile.Profile, a *accountState) error {
	jar := personanet.NewCookieJar()
	loginURL, _ := neturl.Parse(accountLoginBase)
	jar.SetCookies(loginURL, []*fhttp.Cookie{{Name: "p", Value: a.Cookie, Domain: loginURL.Hostname(), Path: "/"}})
	httpClient, err := personanet.NewClient(profile, c.dialer, jar)
	if err != nil {
		return fmt.Errorf("failed to initialize tls_client: %w", err)
	}
	req, err := fhttp.NewRequestWithContext(ctx, fhttp.MethodGet, accountLoginBase+"/?ip_h=&lrt=&role=fast_return&to=L2ZlZWQ", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")
	browserprofile.ApplyFhttp(req, profile)
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	for _, host := range []string{"https://vk.ru/", "https://m.vk.ru/", "https://vk.com/", accountLoginBase + "/"} {
		u, _ := neturl.Parse(host)
		for _, ck := range jar.Cookies(u) {
			if ck.Name == "remixsid" && ck.Value != "" && ck.Value != "DELETED" {
				a.RemixSID = ck.Value
				return nil
			}
		}
	}
	return fmt.Errorf("%w: p cookie did not renew the session", ErrAccountDead)
}

func (c *Client) accountForm(ctx context.Context, httpClient tlsclient.HttpClient, profile browserprofile.Profile, url string, form neturl.Values, cookie string) (map[string]any, error) {
	req, err := fhttp.NewRequestWithContext(ctx, fhttp.MethodPost, url, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Origin", "https://vk.ru")
	req.Header.Set("Referer", "https://vk.ru/")
	req.Header.Set("Sec-Fetch-Site", "same-site")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	browserprofile.ApplyFhttp(req, profile)
	httpResp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = httpResp.Body.Close() }()
	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, err
	}
	var resp map[string]any
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("vk account: HTTP %d", httpResp.StatusCode)
	}
	code, _ := resp["error_code"].(float64)
	if apiErr, ok := resp["error"].(map[string]any); ok {
		code, _ = apiErr["error_code"].(float64)
		resp["error_msg"] = apiErr["error_msg"]
	}
	switch {
	case code == 5:
		return nil, fmt.Errorf("%w: %v", ErrAccountDead, resp["error_msg"])
	case code != 0:
		return nil, fmt.Errorf("vk account: error %d: %v", int(code), resp["error_msg"])
	}
	return resp, nil
}
