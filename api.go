package main

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
)

const (
	maxBody  = 16 << 10
	maxTitle = 40
)

//go:embed bulwark
var bulwarkFiles embed.FS

var transliteration = strings.NewReplacer(
	"à", "a", "á", "a", "â", "a", "ä", "a", "ã", "a", "å", "a", "æ", "ae",
	"ç", "c", "è", "e", "é", "e", "ê", "e", "ë", "e", "ì", "i", "í", "i", "î", "i", "ï", "i",
	"ñ", "n", "ò", "o", "ó", "o", "ô", "o", "ö", "o", "õ", "o", "ø", "o", "œ", "oe",
	"ù", "u", "ú", "u", "û", "u", "ü", "u", "ý", "y", "ÿ", "y", "ß", "ss",
)

var errNoProvider = errors.New("the sign-in provider did not answer")

// apiRoutes serves the Bulwark plugin and the API it calls, on the path Bulwark gives it.
func (s *server) apiRoutes(mux *http.ServeMux) {
	plugin, _ := fs.Sub(bulwarkFiles, "bulwark")
	files := http.StripPrefix("/api/jitsi/bulwark/", http.FileServerFS(plugin))
	mux.Handle("GET /api/jitsi/bulwark/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	}))
	mux.HandleFunc("POST /api/jitsi", s.meeting)
}

func (s *server) meeting(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		answer(w, http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		return
	}
	var body struct {
		Action     string `json:"action"`
		URL        string `json:"url"`
		EventTitle string `json:"eventTitle"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil {
		answer(w, http.StatusBadRequest, map[string]string{"error": "Invalid request body"})
		return
	}
	user, err := s.bearer(r, token)
	if errors.Is(err, errNoProvider) {
		s.log.Error("checking a bearer token", "error", err)
		answer(w, http.StatusBadGateway, map[string]string{"error": errNoProvider.Error()})
		return
	}
	if err != nil {
		answer(w, http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		return
	}
	if body.Action == "join" {
		room, ok := s.roomOfLink(body.URL)
		if !ok {
			answer(w, http.StatusBadRequest, map[string]string{"error": "This is not a meeting link of this Jitsi server"})
			return
		}
		state, _ := json.Marshal(map[string]string{"roomSafe": room})
		answer(w, http.StatusOK, map[string]string{"url": s.cfg.PublicURL + "/authenticate?state=" + url.QueryEscape(string(state))})
		return
	}
	if body.Action != "" {
		answer(w, http.StatusBadRequest, map[string]string{"error": "Unknown action"})
		return
	}
	room := newRoom(body.EventTitle)
	s.log.Info("meeting created", "user", user.Sub, "room", room)
	answer(w, http.StatusOK, map[string]string{"url": s.cfg.JitsiURL + "/" + room})
}

// bearer reads the user an access token belongs to, asking the provider each time so that a withdrawn access stops at once.
func (s *server) bearer(r *http.Request, token string) (userInfo, error) {
	var u userInfo
	ep, err := s.endpoints(r)
	if err != nil {
		return u, errors.Join(errNoProvider, err)
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, ep.UserInfo, nil)
	if err != nil {
		return u, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return u, errors.Join(errNoProvider, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return u, errors.Join(errNoProvider, errors.New(resp.Status))
	}
	if resp.StatusCode != http.StatusOK {
		return u, errors.New(resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&u); err != nil || u.Sub == "" {
		return u, errors.New("no user in the user info")
	}
	return u, nil
}

// roomOfLink returns the room a meeting link names on this Jitsi server.
func (s *server) roomOfLink(link string) (string, bool) {
	base, err := url.Parse(s.cfg.JitsiURL)
	u, err2 := url.Parse(link)
	if err != nil || err2 != nil || !strings.EqualFold(u.Scheme, base.Scheme) || !strings.EqualFold(u.Host, base.Host) {
		return "", false
	}
	room, ok := strings.CutPrefix(u.EscapedPath(), base.EscapedPath()+"/")
	if !ok {
		return "", false
	}
	return safeName(room)
}

// newRoom names a meeting after its title, with 96 random bits so the name cannot be guessed.
func newRoom(title string) string {
	b := make([]byte, 12)
	rand.Read(b)
	tag := hex.EncodeToString(b)
	tag = tag[:8] + "-" + tag[8:]
	var slug strings.Builder
	dash := false
	for _, c := range transliteration.Replace(strings.ToLower(title)) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			if dash && slug.Len() > 0 {
				slug.WriteByte('-')
			}
			slug.WriteRune(c)
			dash = false
		} else {
			dash = true
		}
		if slug.Len() >= maxTitle {
			break
		}
	}
	if slug.Len() == 0 {
		return tag
	}
	return slug.String() + "-" + tag
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
