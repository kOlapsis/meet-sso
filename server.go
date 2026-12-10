package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	cookieName   = "__Host-meet_sso"
	loginTimeout = 10 * time.Minute
	maxPending   = 10000
)

var passedOptions = []string{"config.startWithAudioMuted", "config.startWithVideoMuted", "config.startLowBandwidthMode", "config.prejoinConfig.enabled"}

type pending struct {
	verifier, room, roomSafe string
	options                  []string
	expires                  time.Time
}

type endpoints struct {
	Issuer   string `json:"issuer"`
	Auth     string `json:"authorization_endpoint"`
	Token    string `json:"token_endpoint"`
	UserInfo string `json:"userinfo_endpoint"`
}

type server struct {
	cfg    config
	log    *slog.Logger
	client *http.Client
	now    func() time.Time

	mu      sync.Mutex
	pending map[string]pending
	ep      *endpoints
}

func newServer(cfg config, log *slog.Logger, client *http.Client) *server {
	return &server{cfg: cfg, log: log, client: client, now: time.Now, pending: map[string]pending{}}
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	base, _ := url.Parse(s.cfg.PublicURL)
	mux.HandleFunc("GET "+base.Path+"/authenticate", s.authenticate)
	mux.HandleFunc("GET "+base.Path+"/callback", s.callback)
	return mux
}

func (s *server) authenticate(w http.ResponseWriter, r *http.Request) {
	var state map[string]any
	if err := json.Unmarshal([]byte(r.URL.Query().Get("state")), &state); err != nil {
		http.Error(w, "missing or unreadable state", http.StatusBadRequest)
		return
	}
	room, _ := state["room"].(string)
	roomSafe, _ := state["roomSafe"].(string)
	if roomSafe == "" {
		roomSafe = url.PathEscape(room)
	}
	if room == "" || len(room) > 256 || strings.ContainsAny(room, "/?#") {
		http.Error(w, "missing or invalid room", http.StatusBadRequest)
		return
	}
	var options []string
	for _, k := range passedOptions {
		if v, ok := state[k].(bool); ok {
			options = append(options, fmt.Sprintf("%s=%t", k, v))
		}
	}
	ep, err := s.endpoints(r)
	if err != nil {
		s.fail(w, "discovering the provider", err)
		return
	}
	id, verifier := random(), random()
	if !s.put(id, pending{verifier: verifier, room: room, roomSafe: strings.ToLower(roomSafe), options: options, expires: s.now().Add(loginTimeout)}) {
		http.Error(w, "too many logins in progress", http.StatusServiceUnavailable)
		return
	}
	challenge := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {s.cfg.ClientID},
		"redirect_uri":          {s.cfg.PublicURL + "/callback"},
		"scope":                 {"openid profile email"},
		"state":                 {id},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", MaxAge: int(loginTimeout.Seconds()), Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	noStore(w)
	http.Redirect(w, r, ep.Auth+"?"+q.Encode(), http.StatusFound)
}

func (s *server) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cookie, err := r.Cookie(cookieName)
	if err != nil || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(q.Get("state"))) != 1 {
		http.Error(w, "this login was not started in this browser", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	p, ok := s.take(cookie.Value)
	if !ok {
		http.Error(w, "this login expired, start again from the meeting", http.StatusBadRequest)
		return
	}
	if e := q.Get("error"); e != "" {
		http.Error(w, "the provider refused the login: "+e, http.StatusForbidden)
		return
	}
	ep, err := s.endpoints(r)
	if err != nil {
		s.fail(w, "discovering the provider", err)
		return
	}
	user, err := s.user(r, ep, q.Get("code"), p.verifier)
	if err != nil {
		s.fail(w, "signing the user in", err)
		return
	}
	token, err := s.token(user, p.roomSafe)
	if err != nil {
		s.fail(w, "signing the Jitsi token", err)
		return
	}
	s.log.Info("host signed in", "user", user.Sub, "room", p.roomSafe)
	noStore(w)
	fragment := strings.Join(append([]string{"jwt=" + token}, p.options...), "&")
	http.Redirect(w, r, s.cfg.JitsiURL+"/"+url.PathEscape(p.room)+"#"+fragment, http.StatusFound)
}

func (s *server) fail(w http.ResponseWriter, doing string, err error) {
	s.log.Error(doing, "error", err)
	http.Error(w, "the login failed, try again later", http.StatusBadGateway)
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func (s *server) put(id string, p pending) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) >= maxPending {
		now := s.now()
		for k, v := range s.pending {
			if now.After(v.expires) {
				delete(s.pending, k)
			}
		}
	}
	if len(s.pending) >= maxPending {
		return false
	}
	s.pending[id] = p
	return true
}

func (s *server) take(id string) (pending, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[id]
	delete(s.pending, id)
	return p, ok && !s.now().After(p.expires)
}

func (s *server) endpoints(r *http.Request) (*endpoints, error) {
	s.mu.Lock()
	ep := s.ep
	s.mu.Unlock()
	if ep != nil {
		return ep, nil
	}
	ep = &endpoints{}
	if err := s.getJSON(r, s.cfg.Issuer+"/.well-known/openid-configuration", "", ep); err != nil {
		return nil, err
	}
	if strings.TrimSuffix(ep.Issuer, "/") != s.cfg.Issuer || ep.Auth == "" || ep.Token == "" || ep.UserInfo == "" {
		return nil, fmt.Errorf("the discovery document of %s is for %q or lacks an endpoint", s.cfg.Issuer, ep.Issuer)
	}
	s.mu.Lock()
	s.ep = ep
	s.mu.Unlock()
	return ep, nil
}

type userInfo struct {
	Sub      string `json:"sub"`
	Name     string `json:"name"`
	Username string `json:"preferred_username"`
	Email    string `json:"email"`
}

func (s *server) user(r *http.Request, ep *endpoints, code, verifier string) (userInfo, error) {
	var u userInfo
	if code == "" {
		return u, errors.New("no code in the callback")
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {s.cfg.PublicURL + "/callback"},
		"code_verifier": {verifier},
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, ep.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return u, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(s.cfg.ClientID), url.QueryEscape(s.cfg.ClientSecret))
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := s.do(req, &tok); err != nil {
		return u, fmt.Errorf("exchanging the code: %w", err)
	}
	if tok.AccessToken == "" {
		return u, errors.New("no access token in the token response")
	}
	if err := s.getJSON(r, ep.UserInfo, tok.AccessToken, &u); err != nil {
		return u, fmt.Errorf("reading the user: %w", err)
	}
	if u.Sub == "" {
		return u, errors.New("no sub in the user info")
	}
	return u, nil
}

func (s *server) getJSON(r *http.Request, target, bearer string, v any) error {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return s.do(req, v)
}

func (s *server) do(req *http.Request, v any) error {
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d: %.200s", req.URL.Redacted(), resp.StatusCode, body)
	}
	return json.Unmarshal(body, v)
}

func (s *server) token(u userInfo, room string) (string, error) {
	name := or(u.Name, or(u.Username, u.Email))
	now := s.now()
	claims := map[string]any{
		"iss": s.cfg.AppID, "aud": s.cfg.Audience, "sub": s.cfg.Subject, "room": room,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(s.cfg.TTL).Unix(),
		"context": map[string]any{"user": map[string]any{"id": u.Sub, "name": name, "email": u.Email, "moderator": true}},
	}
	return signHS256(claims, []byte(s.cfg.AppSecret))
}

func signHS256(claims map[string]any, secret []byte) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	unsigned := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc.EncodeToString(payload)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(unsigned))
	return unsigned + "." + enc.EncodeToString(mac.Sum(nil)), nil
}

func random() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
