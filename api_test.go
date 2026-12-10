package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func post(t *testing.T, h http.Handler, body, bearer string) (*http.Response, map[string]string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/jitsi", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Result(), out
}

func TestTheAPIGivesAnUnguessableRoomNamedAfterTheEvent(t *testing.T) {
	h := testServer(t, newProvider(t), time.Now()).routes()
	resp, out := post(t, h, `{"eventTitle":"Réunion d'équipe : BUDGET 2027 !"}`, "at-1")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("answer %d %v", resp.StatusCode, resp.Header)
	}
	room, ok := strings.CutPrefix(out["url"], "https://meet.example.org/")
	if !ok || !regexp.MustCompile(`^reunion-d-equipe-budget-2027-[0-9a-f]{8}-[0-9a-f]{16}$`).MatchString(room) {
		t.Fatalf("url %q", out["url"])
	}
	if _, ok := safeName(room); !ok {
		t.Fatalf("Jitsi would not keep the room %q as it is", room)
	}
	_, again := post(t, h, `{"eventTitle":"Réunion d'équipe : BUDGET 2027 !"}`, "at-1")
	if again["url"] == out["url"] {
		t.Fatal("two meetings of the same title share a room")
	}
}

func TestTheRoomNameKeepsTheTitleShort(t *testing.T) {
	for title, want := range map[string]string{
		"":                            `^[0-9a-f]{8}-[0-9a-f]{16}$`,
		"!!!":                         `^[0-9a-f]{8}-[0-9a-f]{16}$`,
		strings.Repeat("ab ", 30):     `^(ab-){13}a-[0-9a-f]{8}-[0-9a-f]{16}$`,
		strings.Repeat("x", 100):      `^x{40}-[0-9a-f]{8}-[0-9a-f]{16}$`,
		"  Point  hebdo -- Œuvre ß  ": `^point-hebdo-oeuvre-ss-[0-9a-f]{8}-[0-9a-f]{16}$`,
	} {
		if room := newRoom(title); !regexp.MustCompile(want).MatchString(room) {
			t.Errorf("newRoom(%q) = %q, want %s", title, room, want)
		}
	}
}

func TestTheAPIAsksTheProviderWhoHoldsTheToken(t *testing.T) {
	p := newProvider(t)
	h := testServer(t, p, time.Now()).routes()
	for name, c := range map[string]struct {
		bearer, body string
		status       int
	}{
		"no token":        {"", `{"eventTitle":"x"}`, http.StatusUnauthorized},
		"refused token":   {"at-2", `{"eventTitle":"x"}`, http.StatusUnauthorized},
		"no token, bad":   {"", `{`, http.StatusUnauthorized},
		"bad json":        {"at-1", `{`, http.StatusBadRequest},
		"not an object":   {"at-1", `"x"`, http.StatusBadRequest},
		"too large":       {"at-1", `{"eventTitle":"` + strings.Repeat("x", maxBody) + `"}`, http.StatusBadRequest},
		"unknown action":  {"at-1", `{"action":"delete"}`, http.StatusBadRequest},
		"wrong join link": {"at-1", `{"action":"join","url":"https://evil.example.org/room"}`, http.StatusBadRequest},
	} {
		resp, out := post(t, h, c.body, c.bearer)
		if resp.StatusCode != c.status || out["error"] == "" || out["url"] != "" {
			t.Errorf("%s: %d %v, want %d with an error", name, resp.StatusCode, out, c.status)
		}
	}
	p.broken = true
	if resp, out := post(t, h, `{"eventTitle":"x"}`, "at-1"); resp.StatusCode != http.StatusBadGateway || out["url"] != "" {
		t.Fatalf("provider down: %d %v", resp.StatusCode, out)
	}
}

func TestTheAPIRefusesAWithdrawnUserAtOnce(t *testing.T) {
	p := newProvider(t)
	h := testServer(t, p, time.Now()).routes()
	if resp, _ := post(t, h, `{"eventTitle":"x"}`, "at-1"); resp.StatusCode != http.StatusOK {
		t.Fatalf("before: %d", resp.StatusCode)
	}
	p.userinfo = `{}`
	if resp, _ := post(t, h, `{"eventTitle":"x"}`, "at-1"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a user info without a user still opened a room: %d", resp.StatusCode)
	}
}

func TestJoiningSendsTheHostThroughTheirOwnSignIn(t *testing.T) {
	p := newProvider(t)
	s := testServer(t, p, time.Now())
	h := s.routes()
	for link, room := range map[string]string{
		"https://meet.example.org/point-1a2b3c4d-0123456789abcdef":       "point-1a2b3c4d-0123456789abcdef",
		"https://MEET.example.org/Caf%C3%A9?jwt=old#config.x=1":          "caf%c3%a9",
		"https://meet.example.org/standup-1a2b3c4d-0123456789abcdef?x=1": "standup-1a2b3c4d-0123456789abcdef",
	} {
		resp, out := post(t, h, `{"action":"join","url":"`+link+`"}`, "at-1")
		target, ok := strings.CutPrefix(out["url"], "https://meet.example.org/sso/authenticate?state=")
		if resp.StatusCode != http.StatusOK || !ok {
			t.Fatalf("%s: %d %v", link, resp.StatusCode, out)
		}
		state, _ := url.QueryUnescape(target)
		var got map[string]string
		if json.Unmarshal([]byte(state), &got) != nil || got["roomSafe"] != room || len(got) != 1 {
			t.Fatalf("%s: state %q", link, state)
		}
		cookie, _ := start(t, s, p, state)
		if l, ok := s.open(cookie.Value); !ok || l.Room != room || l.Path != room {
			t.Fatalf("%s: the login goes to %+v", link, l)
		}
	}
	for _, link := range []string{
		"http://meet.example.org/room", "https://meet.example.org/", "https://meet.example.org/team/room",
		"https://meet.example.org/%2e%2e", "https://meet.example.org.evil/room", "not a link", "",
	} {
		if resp, out := post(t, h, `{"action":"join","url":"`+link+`"}`, "at-1"); resp.StatusCode != http.StatusBadRequest || out["url"] != "" {
			t.Errorf("%q: %d %v", link, resp.StatusCode, out)
		}
	}
}

func TestTheAPIAnswersOnlyPOST(t *testing.T) {
	h := testServer(t, newProvider(t), time.Now()).routes()
	if resp := get(t, h, "/api/jitsi", nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/jitsi: %d", resp.StatusCode)
	}
}

func TestThePluginIsServedWithEveryTextItUses(t *testing.T) {
	h := testServer(t, newProvider(t), time.Now()).routes()
	read := func(name string) []byte {
		resp := get(t, h, "/api/jitsi/bulwark/"+name, nil)
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-cache" || len(body) == 0 {
			t.Fatalf("%s: %d %v", name, resp.StatusCode, resp.Header)
		}
		return body
	}
	var m struct {
		ID, Version, Entrypoint string
		Permissions             []string
		APIPostPaths            []string `json:"apiPostPaths"`
		Locales                 map[string]map[string]string
	}
	if err := json.Unmarshal(read("manifest.json"), &m); err != nil {
		t.Fatal(err)
	}
	if m.ID != "kolapsis-jitsi" || m.Entrypoint != "index.js" || !slices.Equal(m.APIPostPaths, []string{"/api/jitsi"}) || !slices.Contains(m.Permissions, "http:post") {
		t.Fatalf("manifest %+v", m)
	}
	code := string(read("index.js"))
	if m := regexp.MustCompile(`\b(?:const|let|var|function|class)\s+(?:module|exports|require|React|ReactDOM|JsxRuntime|console)\b`).FindString(code); m != "" {
		t.Fatalf("the plugin declares %q, a parameter of the function Bulwark wraps the bundle in", m)
	}
	used := regexp.MustCompile(`\bt\("([a-zA-Z]+)"|i18n\.t\("([a-zA-Z]+)"`).FindAllStringSubmatch(code, -1)
	if len(used) < 5 {
		t.Fatalf("found %d texts in the plugin", len(used))
	}
	for lang, texts := range m.Locales {
		if len(texts) != len(m.Locales["en"]) {
			t.Errorf("%s has %d texts, en has %d", lang, len(texts), len(m.Locales["en"]))
		}
		for _, u := range used {
			if key := u[1] + u[2]; texts[key] == "" {
				t.Errorf("%s lacks %q", lang, key)
			}
		}
	}
	if len(m.Locales) < 2 || m.Locales["fr"] == nil {
		t.Fatalf("locales %v", m.Locales)
	}
	if resp := get(t, h, "/api/jitsi/bulwark/missing.js", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing file: %d", resp.StatusCode)
	}
}
