package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

type provider struct {
	*httptest.Server
	challenge string
	userinfo  string
	used      map[string]bool
	broken    bool
}

func newProvider(t *testing.T) *provider {
	t.Helper()
	p := &provider{userinfo: `{"sub":"u-42","name":"Alice Martin","preferred_username":"alice","email":"alice@example.org"}`, used: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(endpoints{Issuer: p.URL, Auth: p.URL + "/auth", Token: p.URL + "/token", UserInfo: p.URL + "/userinfo"})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		id, secret, _ := r.BasicAuth()
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if id != "meet" || secret != "s3cr%t" || r.FormValue("code") != "good-code" || p.used[p.challenge] || r.FormValue("redirect_uri") != "https://meet.example.org/sso/callback" ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != p.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		p.used[p.challenge] = true
		_, _ = io.WriteString(w, `{"access_token":"at-1","token_type":"Bearer"}`)
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		if p.broken {
			http.Error(w, "", http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("Authorization") != "Bearer at-1" {
			http.Error(w, "", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, p.userinfo)
	})
	p.Server = httptest.NewTLSServer(mux)
	t.Cleanup(p.Close)
	return p
}

func testServer(t *testing.T, p *provider, now time.Time) *server {
	t.Helper()
	cfg, err := loadConfig(func(k string) string {
		return map[string]string{
			"OIDC_ISSUER": p.URL, "OIDC_CLIENT_ID": "meet", "OIDC_CLIENT_SECRET": "s3cr%t",
			"PUBLIC_URL": "https://meet.example.org/sso", "JITSI_URL": "https://meet.example.org/",
			"JWT_APP_ID": "superkloud", "JWT_APP_SECRET": "app-secret",
		}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(cfg, slog.New(slog.DiscardHandler), p.Client())
	s.now = func() time.Time { return now }
	return s
}

func get(t *testing.T, h http.Handler, target string, cookie *http.Cookie) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result()
}

func start(t *testing.T, s *server, p *provider, state string) (*http.Cookie, url.Values) {
	t.Helper()
	resp := get(t, s.routes(), "/sso/authenticate?state="+url.QueryEscape(state), nil)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc.String(), p.URL+"/auth?") {
		t.Fatalf("authenticate: %d to %q", resp.StatusCode, loc)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != cookieName || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Path != "/" {
		t.Fatalf("cookies = %+v", cookies)
	}
	q := loc.Query()
	p.challenge = q.Get("code_challenge")
	if q.Get("state") == "" || strings.Contains(cookies[0].Value, q.Get("state")) || q.Get("code_challenge_method") != "S256" || q.Get("client_id") != "meet" ||
		q.Get("redirect_uri") != "https://meet.example.org/sso/callback" || q.Get("scope") != "openid profile email" {
		t.Fatalf("authorization request = %v", q)
	}
	return cookies[0], q
}

func landing(t *testing.T, resp *http.Response) (target, token string, options []string) {
	t.Helper()
	target, fragment, _ := strings.Cut(resp.Header.Get("Location"), "#")
	params := strings.Split(fragment, "&")
	quoted, ok := strings.CutPrefix(params[0], "jwt=")
	if !ok {
		t.Fatalf("fragment %q", fragment)
	}
	quoted, _ = url.QueryUnescape(quoted)
	if err := json.Unmarshal([]byte(quoted), &token); err != nil {
		t.Fatalf("the jwt of %q is not a JSON string, Jitsi would drop it", fragment)
	}
	return target, token, params[1:]
}

func claimsOf(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q", token)
	}
	mac := hmac.New(sha256.New, []byte("app-secret"))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) != parts[2] {
		t.Fatal("bad signature")
	}
	header, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if string(header) != `{"alg":"HS256","typ":"JWT"}` {
		t.Fatalf("header %s", header)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestAHostSignsInAndLandsInTheRoomWithAToken(t *testing.T) {
	p := newProvider(t)
	now := time.Unix(1_800_000_000, 0)
	s := testServer(t, p, now)
	cookie, q := start(t, s, p, `{"room":"Daily-Standup","roomSafe":"daily-standup","config.startWithAudioMuted":true,"config.prejoinConfig.enabled":false,"iceServers.replace":"turn:evil","config.startWithVideoMuted":"yes"}`)

	resp := get(t, s.routes(), "/sso/callback?code=good-code&state="+q.Get("state"), cookie)
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("callback: %d %v", resp.StatusCode, resp.Header)
	}
	target, token, options := landing(t, resp)
	if target != "https://meet.example.org/daily-standup" || !slices.Equal(options, []string{"config.startWithAudioMuted=true"}) {
		t.Fatalf("landing on %q with %q", target, options)
	}
	claims := claimsOf(t, token)
	user := claims["context"].(map[string]any)["user"].(map[string]any)
	if claims["iss"] != "superkloud" || claims["aud"] != "jitsi" || claims["sub"] != "meet.jitsi" || claims["room"] != "daily-standup" ||
		claims["exp"] != float64(now.Add(12*time.Hour).Unix()) || claims["nbf"] != float64(now.Unix()) ||
		user["id"] != "u-42" || user["name"] != "Alice Martin" || user["email"] != "alice@example.org" || user["moderator"] != true {
		t.Fatalf("claims = %v", claims)
	}

	if resp := get(t, s.routes(), "/sso/callback?code=good-code&state="+q.Get("state"), cookie); resp.StatusCode != http.StatusBadGateway || resp.Header.Get("Location") != "" {
		t.Fatalf("replayed callback: %d", resp.StatusCode)
	}
}

func TestTheHostLandsInTheTenantOfTheRoom(t *testing.T) {
	p := newProvider(t)
	s := testServer(t, p, time.Now())
	cookie, q := start(t, s, p, `{"room":"standup","roomSafe":"standup","tenant":"Team"}`)
	target, token, _ := landing(t, get(t, s.routes(), "/sso/callback?code=good-code&state="+q.Get("state"), cookie))
	if target != "https://meet.example.org/team/standup" || claimsOf(t, token)["room"] != "standup" {
		t.Fatalf("landing on %q with room %v", target, claimsOf(t, token)["room"])
	}
}

func TestTheHostLandsInTheRoomTheTokenNames(t *testing.T) {
	p := newProvider(t)
	s := testServer(t, p, time.Now())
	cookie, q := start(t, s, p, `{"room":"Caf%C3%A9","roomSafe":"caf%c3%a9"}`)
	target, token, _ := landing(t, get(t, s.routes(), "/sso/callback?code=good-code&state="+q.Get("state"), cookie))
	if target != "https://meet.example.org/caf%c3%a9" || claimsOf(t, token)["room"] != "caf%c3%a9" {
		t.Fatalf("landing on %q with room %v", target, claimsOf(t, token)["room"])
	}
}

func TestTheNameFallsBackToTheUsername(t *testing.T) {
	p := newProvider(t)
	p.userinfo = `{"sub":"u-7","preferred_username":"bob"}`
	s := testServer(t, p, time.Now())
	cookie, q := start(t, s, p, `{"room":"x"}`)
	_, token, _ := landing(t, get(t, s.routes(), "/sso/callback?code=good-code&state="+q.Get("state"), cookie))
	if user := claimsOf(t, token)["context"].(map[string]any)["user"].(map[string]any); user["name"] != "bob" {
		t.Fatalf("user = %v", user)
	}
}

func TestACallbackIsRefused(t *testing.T) {
	p := newProvider(t)
	now := time.Unix(1_800_000_000, 0)
	cases := []struct {
		name   string
		query  func(state string) string
		cookie func(c *http.Cookie) *http.Cookie
		later  time.Duration
		want   int
	}{
		{"without the cookie", func(st string) string { return "code=good-code&state=" + st }, func(*http.Cookie) *http.Cookie { return nil }, 0, http.StatusBadRequest},
		{"with another browser's cookie", func(st string) string { return "code=good-code&state=" + st },
			func(c *http.Cookie) *http.Cookie { return &http.Cookie{Name: c.Name, Value: "other"} }, 0, http.StatusBadRequest},
		{"with a tampered cookie", func(st string) string { return "code=good-code&state=" + st },
			func(c *http.Cookie) *http.Cookie {
				return &http.Cookie{Name: c.Name, Value: tamper(c.Value)}
			}, 0, http.StatusBadRequest},
		{"with another state", func(string) string { return "code=good-code&state=" + random() }, func(c *http.Cookie) *http.Cookie { return c }, 0, http.StatusBadRequest},
		{"after ten minutes", func(st string) string { return "code=good-code&state=" + st }, func(c *http.Cookie) *http.Cookie { return c }, 11 * time.Minute, http.StatusBadRequest},
		{"when the provider refused", func(st string) string { return "error=access_denied&state=" + st }, func(c *http.Cookie) *http.Cookie { return c }, 0, http.StatusForbidden},
		{"with a code the provider rejects", func(st string) string { return "code=bad&state=" + st }, func(c *http.Cookie) *http.Cookie { return c }, 0, http.StatusBadGateway},
		{"without a code", func(st string) string { return "state=" + st }, func(c *http.Cookie) *http.Cookie { return c }, 0, http.StatusBadGateway},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := testServer(t, p, now)
			cookie, q := start(t, s, p, `{"room":"r"}`)
			s.now = func() time.Time { return now.Add(tc.later) }
			resp := get(t, s.routes(), "/sso/callback?"+tc.query(q.Get("state")), tc.cookie(cookie))
			if resp.StatusCode != tc.want || resp.Header.Get("Location") != "" {
				t.Fatalf("status %d, location %q, want %d", resp.StatusCode, resp.Header.Get("Location"), tc.want)
			}
		})
	}
}

func TestAnAuthenticateRequestIsRefused(t *testing.T) {
	p := newProvider(t)
	s := testServer(t, p, time.Now())
	for name, state := range map[string]string{
		"no state":             "",
		"unreadable state":     "{",
		"no room":              `{}`,
		"room with a slash":    `{"room":"a/b"}`,
		"room with a hash":     `{"room":"a#b"}`,
		"room with a space":    `{"room":"a b"}`,
		"parent room":          `{"room":".."}`,
		"every room":           `{"room":"x","roomSafe":"*"}`,
		"broken escape":        `{"roomSafe":"caf%c3%a"}`,
		"room safe too long":   `{"room":"x","roomSafe":"` + strings.Repeat("a", 1024) + `"}`,
		"encoded parent room":  `{"room":"x","roomSafe":"%2e%2e"}`,
		"tenant with a slash":  `{"room":"x","tenant":"a/b"}`,
		"parent tenant":        `{"room":"x","tenant":".."}`,
		"room safe with query": `{"room":"x","roomSafe":"a?b=c"}`,
	} {
		if resp := get(t, s.routes(), "/sso/authenticate?state="+url.QueryEscape(state), nil); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
}

func TestTheProviderMustBeTheConfiguredIssuer(t *testing.T) {
	p := newProvider(t)
	s := testServer(t, p, time.Now())
	s.cfg.Issuer = p.URL + "/other"
	if resp := get(t, s.routes(), "/sso/authenticate?state="+url.QueryEscape(`{"room":"r"}`), nil); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestLoadConfig(t *testing.T) {
	base := map[string]string{
		"OIDC_ISSUER": "https://console.example.org", "OIDC_CLIENT_ID": "meet", "OIDC_CLIENT_SECRET": "s",
		"PUBLIC_URL": "https://meet-auth.example.org", "JITSI_URL": "https://meet.example.org",
		"JWT_APP_ID": "app", "JWT_APP_SECRET": "secret",
	}
	for name, change := range map[string][2]string{
		"missing secret": {"JWT_APP_SECRET", ""},
		"plain http":     {"JITSI_URL", "http://meet.example.org"},
		"ttl too long":   {"JWT_TTL", "25h"},
		"ttl unreadable": {"JWT_TTL", "soon"},
		"ttl zero":       {"JWT_TTL", "0s"},
		"issuer no host": {"OIDC_ISSUER", "https://"},
	} {
		env := map[string]string{}
		for k, v := range base {
			env[k] = v
		}
		env[change[0]] = change[1]
		if _, err := loadConfig(func(k string) string { return env[k] }); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c, err := loadConfig(func(k string) string { return base[k] })
	if err != nil || c.TTL != 12*time.Hour || c.Audience != "jitsi" || c.Subject != "meet.jitsi" || c.Listen != ":8080" {
		t.Fatalf("defaults: %+v, %v", c, err)
	}
}

func tamper(v string) string {
	b := []byte(v)
	i := len(b) / 2
	b[i] = map[bool]byte{true: 'B', false: 'A'}[b[i] == 'A']
	return string(b)
}
