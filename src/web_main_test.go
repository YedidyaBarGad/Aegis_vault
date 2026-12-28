//go:build web

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const testPassword = "aB1!c2D3"

// newTestServer runs the app in an empty directory, so tests never touch real vaults.
func newTestServer(t *testing.T) string {
	t.Chdir(t.TempDir())
	t.Setenv("USERS_FILE_ENCRYPTION_KEY", "test key")
	if err := os.Mkdir(usersDir, 0700); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(newHandler())
	t.Cleanup(server.Close)
	return server.URL
}

// send makes a request without following redirects. It returns the response and its body.
func send(t *testing.T, method, address, cookie string, form url.Values, headers ...string) (*http.Response, string) {
	t.Helper()
	r, err := http.NewRequest(method, address, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Cookie", cookie)
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	response, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response, string(body)
}

func register(t *testing.T, server, username string) (*http.Response, string) {
	t.Helper()
	return send(t, "POST", server+"/register", "", url.Values{"username": {username}, "password": {testPassword}, "confirm_password": {testPassword}})
}

// login returns the session cookie, or "" if the login was refused.
func login(t *testing.T, server, username string) string {
	t.Helper()
	response, _ := send(t, "POST", server+"/login", "", url.Values{"username": {username}, "password": {testPassword}})
	cookie, _, _ := strings.Cut(response.Header.Get("Set-Cookie"), ";")
	return cookie
}

func TestLogoutEndsSession(t *testing.T) {
	server := newTestServer(t)
	register(t, server, "alice")
	cookie := login(t, server, "alice")
	if cookie == "" {
		t.Fatal("Login failed")
	}
	if response, _ := send(t, "GET", server+"/api/creds", cookie, nil); response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Logged-in request failed or may be cached: %v", response)
	}
	send(t, "POST", server+"/logout", cookie, nil)
	if response, _ := send(t, "GET", server+"/api/creds", cookie, nil); response.StatusCode != http.StatusSeeOther {
		t.Errorf("Cookie still works after logout: got status %d", response.StatusCode)
	}
}

func TestConcurrentAddsKeepEveryCredential(t *testing.T) {
	server := newTestServer(t)
	register(t, server, "alice")
	cookie := login(t, server, "alice")

	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			send(t, "POST", server+"/add", cookie, url.Values{"site": {"site" + strconv.Itoa(i)}, "username": {"u"}, "password": {"p"}})
		})
	}
	wg.Wait()

	if _, body := send(t, "GET", server+"/api/creds", cookie, nil); strings.Count(body, `"Site"`) != 6 {
		t.Errorf("Expected 6 credentials, got: %s", body)
	}
}

func TestRegisterNeverOverwritesVault(t *testing.T) {
	server := newTestServer(t)
	// These two usernames have the same vault file name
	const victim, attacker = "user1209655", "user2115156"
	register(t, server, victim)
	cookie := login(t, server, victim)
	send(t, "POST", server+"/add", cookie, url.Values{"site": {"bank.com"}, "username": {"u"}, "password": {"p"}})

	for _, username := range []string{victim, strings.ToUpper(victim), attacker} {
		if response, body := register(t, server, username); response.StatusCode != http.StatusOK || !strings.Contains(body, "already exists") {
			t.Errorf("Registration of %s should have been refused, got status %d", username, response.StatusCode)
		}
	}
	if response, _ := register(t, server, strings.Repeat("x", maxUsernameLength+1)); response.StatusCode != http.StatusOK {
		t.Error("Registration with a long username should have been refused")
	}
	if _, body := send(t, "GET", server+"/api/creds", cookie, nil); !strings.Contains(body, "bank.com") {
		t.Errorf("The vault was overwritten: %s", body)
	}
}

func TestRequestsFromOtherSitesAreRefused(t *testing.T) {
	server := newTestServer(t)
	for _, site := range []string{"cross-site", "same-site"} {
		if response, _ := send(t, "POST", server+"/login", "", nil, "Sec-Fetch-Site", site); response.StatusCode != http.StatusForbidden {
			t.Errorf("%s form: got status %d, want %d", site, response.StatusCode, http.StatusForbidden)
		}
	}
}

func TestLoginAttemptsAreLimited(t *testing.T) {
	server := newTestServer(t)
	for i := range maxAttemptsPerMinute + 1 {
		response, _ := send(t, "POST", server+"/login", "", url.Values{"username": {"alice"}, "password": {"wrong"}})
		if blocked := response.StatusCode == http.StatusTooManyRequests; blocked != (i == maxAttemptsPerMinute) {
			t.Errorf("Attempt %d: got status %d", i+1, response.StatusCode)
		}
	}

	// A client must not escape the limit with a faked header, but a configured proxy header separates clients
	for _, header := range []string{"", "CF-Connecting-IP"} {
		t.Setenv("CLIENT_IP_HEADER", header)
		response, _ := send(t, "POST", server+"/login", "", nil, "CF-Connecting-IP", "192.0.2.1")
		if blocked := response.StatusCode == http.StatusTooManyRequests; blocked != (header == "") {
			t.Errorf("CLIENT_IP_HEADER=%q: got status %d", header, response.StatusCode)
		}
	}
}

func TestClientAddress(t *testing.T) {
	t.Setenv("CLIENT_IP_HEADER", "CF-Connecting-IP")
	for sent, want := range map[string]string{
		"192.0.2.1":            "192.0.2.1",
		"::ffff:192.0.2.1":     "192.0.2.1",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:db8:1:2::9":      "2001:db8:1:2::/64",
		"":                     "10.0.0.1",
		"nonsense":             "10.0.0.1",
	} {
		r := httptest.NewRequest("POST", "/login", nil)
		r.RemoteAddr = "10.0.0.1:1234"
		r.Header.Set("CF-Connecting-IP", sent)
		if got := clientAddress(r); got != want {
			t.Errorf("clientAddress with header %q: got %q, want %q", sent, got, want)
		}
	}
}
