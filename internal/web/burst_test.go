package web

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"hhub/internal/signin"
)

// Tests for S-RATE-5: tries that arrive together cannot pass the limit, and a try without an answer about the
// password or code is given back.

const burstSize = 30

// checkBurst sends burstSize tries at the same moment. At most 10 may get the status wrong; the rest must be
// blocked (429) or busy (409). open, if set, lets the checks go on once every try is under way.
func checkBurst(t *testing.T, wrong int, open func(), try func(i int) int) {
	t.Helper()
	got, start := make([]int, burstSize), make(chan struct{})
	var wg sync.WaitGroup
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			got[i] = try(i)
		}()
	}
	close(start)
	if open != nil {
		time.Sleep(300 * time.Millisecond)
		open()
	}
	wg.Wait()
	checked := 0
	for _, code := range got {
		switch code {
		case wrong:
			checked++
		case 429, 409:
		default:
			t.Errorf("unexpected answer: %d", code)
		}
	}
	if checked == 0 || checked > 10 {
		t.Errorf("%d of %d tries were checked", checked, burstSize)
	}
}

type hmap = map[string]string

// from makes a request to the server itself, from its own address, so each test has a limiter key of its own.
func (c *tc) from(ip, method, path, body string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://hub.local"+path, strings.NewReader(body))
	r.RemoteAddr = ip + ":50000"
	if method == "POST" {
		r.Header.Set("Origin", "http://hub.local")
		r.Header.Set("Content-Type", "application/json")
	}
	for _, ck := range cookies {
		r.AddCookie(ck)
	}
	w := httptest.NewRecorder()
	c.sv.ServeHTTP(w, r)
	return w
}

// burstClaimed is a household with the admin "mom"; the cookies are her session.
func burstClaimed(t *testing.T) (*tc, []*http.Cookie) {
	t.Helper()
	c, _ := newTC(t)
	if c.claim(c.c) != 200 {
		t.Fatal("claim")
	}
	return c, c.cookies()
}

func (c *tc) cookies() []*http.Cookie {
	r, _ := http.NewRequest("GET", c.srv.URL, nil)
	return c.c.Jar.Cookies(r.URL)
}

func (c *tc) uid(t *testing.T) int64 {
	u, err := c.sv.Store.Login("mom", testPW)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func TestBurstSetupCode(t *testing.T) {
	c, _ := newTC(t)
	checkBurst(t, 401, nil, func(int) int {
		return c.from("192.168.1.31", "POST", "/api/setup", `{"Code":"AAAA-BBBB-CCCC-DDDD","Password":"`+testPW+`","Password2":"`+testPW+`"}`, nil).Code
	})
}

func TestBurstLogin(t *testing.T) {
	c, _ := burstClaimed(t)
	checkBurst(t, 401, nil, func(int) int {
		return c.from("192.168.1.31", "POST", "/api/login", `{"Username":"mom","Password":"not the password"}`, nil).Code
	})
}

func TestBurstCode(t *testing.T) {
	c, _ := burstClaimed(t)
	turnOn(t, c, c.c)
	uid := strconv.FormatInt(c.uid(t), 10)
	var steps []string
	for range burstSize {
		tok, err := c.sv.step.Begin(uid)
		if err != nil {
			t.Fatal(err)
		}
		steps = append(steps, tok)
	}
	ch := make(chan struct{})
	c.sv.Store.Now = func() time.Time { <-ch; return time.Now() }
	checkBurst(t, 401, func() { close(ch) }, func(i int) int {
		return c.from("192.168.1.31", "POST", "/api/login/code", `{"Code":"000000"}`, []*http.Cookie{{Name: stepCookie, Value: steps[i]}}).Code
	})
}

func TestBurstSettings(t *testing.T) {
	c, _ := burstClaimed(t)
	if code, st := c.do(c.c, "POST", "/api/me/2fa/start", nil, nil); code != 200 {
		t.Fatalf("start: %d %v", code, st)
	}
	t.Run("second step on, code", func(t *testing.T) {
		ck := c.cookies()
		checkBurst(t, 400, nil, func(int) int {
			return c.from("192.168.1.39", "POST", "/api/me/2fa/enable", `{"Code":"000000"}`, ck).Code
		})
	})
	turnOn(t, c, c.c)
	ck := c.cookies()
	for i, x := range []struct {
		name, path, body string
		wrong            int
	}{
		{"password change", "/api/me/password", `{"Current":"not it","New":"another long one 1"}`, 400},
		{"assistant token", "/api/me/agent-token", `{"Password":"not it"}`, 403},
		{"second step off, password", "/api/me/2fa/disable", `{"Password":"not it","Code":"000000"}`, 400},
		{"second step off, code", "/api/me/2fa/disable", `{"Password":"` + testPW + `","Code":"000000"}`, 400},
		{"backup codes, password", "/api/me/2fa/backup", `{"Password":"not it","Code":"000000"}`, 400},
		{"backup codes, code", "/api/me/2fa/backup", `{"Password":"` + testPW + `","Code":"000000"}`, 400},
	} {
		t.Run(x.name, func(t *testing.T) {
			ip := "192.168.1." + strconv.Itoa(40+i)
			checkBurst(t, x.wrong, nil, func(int) int { return c.from(ip, "POST", x.path, x.body, ck).Code })
		})
	}
}

// ssoCallbacks makes n sign-ins that are back from the provider and returns a function that finishes sign-in i.
func ssoCallbacks(t *testing.T, c *tc, n int, ip string) func(i int) string {
	t.Helper()
	p := turnOnSSO(t, c, false)
	type back struct {
		to string
		ck []*http.Cookie
	}
	var backs []back
	for range n {
		w := c.from(ip, "GET", "/auth/oidc/start", "", nil)
		backs = append(backs, back{"/auth/oidc/callback?" + p.Authorize(t, w.Header().Get("Location")).Encode(), w.Result().Cookies()})
	}
	return func(i int) string { return c.from(ip, "GET", backs[i].to, "", backs[i].ck).Header().Get("Location") }
}

// Single sign-on answers for a key that is not linked are failed tries (S-OIDC-10).
func TestBurstSSOCallback(t *testing.T) {
	c, _ := burstClaimed(t)
	finish := ssoCallbacks(t, c, burstSize, "192.168.1.31")
	checkBurst(t, 401, nil, func(i int) int {
		switch finish(i) {
		case "/?sso=unknown":
			return 401
		case "/?sso=blocked":
			return 429
		}
		return 500
	})
}

func TestBurstSSOStart(t *testing.T) {
	c, _ := burstClaimed(t)
	sso, err := signin.NewSSO(signin.SSOConfig{Issuer: slowNothing(t), ClientID: "x", ClientSecret: "y", RedirectURL: c.srv.URL + "/auth/oidc/callback"})
	if err != nil {
		t.Fatal(err)
	}
	c.sv.SSO = sso
	checkBurst(t, 401, nil, func(int) int {
		switch c.from("192.168.1.31", "GET", "/auth/oidc/start", "", nil).Header().Get("Location") {
		case "/?sso=failed":
			return 401
		case "/?sso=blocked":
			return 429
		}
		return 500
	})
}

// slowNothing is a provider that answers every request with an error after a moment.
func slowNothing(t *testing.T) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		http.Error(w, "down", 503)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// triesUsed is how many tries of a name from ip are counted: it counts the ones still allowed.
func triesUsed(c *tc, ip, name string) int {
	free := 0
	for key := signin.LimitKey(ip, name); !c.sv.limit.Blocked(key); c.sv.limit.Fail(key) {
		free++
	}
	return 10 - free
}

func TestNoAnswerUsesNoTry(t *testing.T) {
	c, ck := burstClaimed(t)
	// usesNoTry sends the request 12 times, more than the limit. None may count.
	usesNoTry := func(t *testing.T, ip, name string, want int, path, body string, ck []*http.Cookie) {
		t.Helper()
		for range 12 {
			if w := c.from(ip, "POST", path, body, ck); w.Code != want {
				t.Fatalf("%s: %d %s", path, w.Code, w.Body)
			}
		}
		if n := triesUsed(c, ip, name); n != 0 {
			t.Errorf("%s: %d tries used", path, n)
		}
	}
	usesNoTry(t, "192.168.1.31", "mom", 400, "/api/me/password", `{"Current":"`+testPW+`","New":"short"}`, ck)
	usesNoTry(t, "192.168.1.32", "mom", 200, "/api/me/agent-token", `{"Password":"`+testPW+`"}`, ck)
	usesNoTry(t, "192.168.1.33", "mom", 400, "/api/me/2fa/disable", `{"Password":"`+testPW+`","Code":"000000"}`, ck) // it is off
	usesNoTry(t, "192.168.1.34", "mom", 400, "/api/me/2fa/backup", `{"Password":"`+testPW+`","Code":"000000"}`, ck)
	usesNoTry(t, "192.168.1.35", "mom", 400, "/api/login", `not json`, nil)
	usesNoTry(t, "192.168.1.41", "mom", 400, "/api/me/2fa/enable", `{"Code":"000000"}`, ck) // no key is waiting

	turnOn(t, c, c.c)
	uid := strconv.FormatInt(c.uid(t), 10)
	c.sv.step = &signin.SecondStep{Max: 1}
	tok, err := c.sv.step.Begin(uid)
	if err != nil {
		t.Fatal(err)
	}
	usesNoTry(t, "192.168.1.36", "mom", 503, "/api/login", `{"Username":"mom","Password":"`+testPW+`"}`, nil)
	step := []*http.Cookie{{Name: stepCookie, Value: tok}}
	usesNoTry(t, "192.168.1.37", "mom", 400, "/api/login/code", `not json`, step)

	// another check of the same step is running
	ch, in := make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.sv.step.Check(tok, func(string) (bool, error) { close(in); <-ch; return false, nil })
	}()
	<-in
	usesNoTry(t, "192.168.1.38", "mom", 409, "/api/login/code", `{"Code":"000000"}`, step)
	close(ch)
	<-done

	// the password is right, but the member cannot be read
	c, _ = burstClaimed(t)
	if _, err := c.sv.Store.DB.Exec(`ALTER TABLE users RENAME COLUMN color TO colour`); err != nil {
		t.Fatal(err)
	}
	usesNoTry(t, "192.168.1.40", "mom", 401, "/api/login", `{"Username":"mom","Password":"`+testPW+`"}`, nil)

	un, _ := newTC(t)
	c = un
	usesNoTry(t, "192.168.1.39", "#setup", 400, "/api/setup", `{"Code":"`+un.code+`","Password":"short","Password2":"short"}`, nil)
}

func TestSSOTries(t *testing.T) {
	c, _ := burstClaimed(t)
	turnOn(t, c, c.c)
	finish := ssoCallbacks(t, c, 14, "192.168.1.31") // starts that work use no try
	if n := triesUsed(c, "192.168.1.31", signin.SSOLimitName); n != 0 {
		t.Fatalf("starts that work: %d tries used", n)
	}
	c.sv.limit = &signin.Limiter{}
	if _, err := c.sv.Store.DB.Exec(`UPDATE users SET oidc_key=? WHERE username='mom'`, c.sv.SSO.Config.Issuer+"|user-1"); err != nil {
		t.Fatal(err)
	}
	if to := finish(0); to != "/" {
		t.Fatalf("linked sign-in went to %q", to)
	}
	if n := triesUsed(c, "192.168.1.31", "mom"); n != 1 { // S-2FA-5: counted until the code is right
		t.Errorf("pending step: %d tries used", n)
	}
	if to := finish(1); to != "/?sso=blocked" {
		t.Errorf("blocked name went to %q", to)
	}
	c.sv.limit = &signin.Limiter{}
	c.sv.ssoStep = &signin.SecondStep{Max: 1}
	c.sv.ssoStep.Begin("1")
	for i := range 12 {
		if to := finish(2 + i); to != "/?sso=failed" {
			t.Fatalf("no room for a second step: %q", to)
		}
	}
	if n := triesUsed(c, "192.168.1.31", "mom"); n != 0 {
		t.Errorf("no room for a second step: %d tries used", n)
	}
}
