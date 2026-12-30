// Vendored from aon082910/aon-signin go/signin at commit 5ecbb8d (AoN Sign-In Spec 2.2.0).
// Do not edit here: fix aon-signin, then copy the files again.

package signin

import (
	"strings"
	"sync"
	"time"
)

// Limiter counts failed sign-in tries per key (S-RATE-1, S-RATE-2) and per client address (S-RATE-4).
// Use Attempt before the password check, so tries that arrive together cannot all pass (S-RATE-5).
// Safe for concurrent use.
type Limiter struct {
	Max    int           // failures allowed in Window per key (default 10)
	Window time.Duration // default 15 minutes
	Now    func() time.Time
	// MaxPerClient is the number of failures in Window, over all names, that blocks a client address
	// (S-RATE-4). 0: 50; negative: no cap. It is never below Max.
	MaxPerClient int

	mu      sync.Mutex
	hits    map[string]*hit
	clients map[string]map[string]*hit // client address: its keys in hits
}

type hit struct {
	n     int
	first time.Time
}

// LimitKey builds the key from the client address and the username (case-insensitive). The address cap
// (S-RATE-4) reads the address from it, so build every key with LimitKey.
func LimitKey(client, username string) string { return client + "|" + strings.ToLower(username) }

func (l *Limiter) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *Limiter) cfg() (int, time.Duration, int) {
	m, w, c := l.Max, l.Window, l.MaxPerClient
	if m <= 0 {
		m = 10
	}
	if w <= 0 {
		w = 15 * time.Minute
	}
	if c == 0 {
		c = 50
	}
	if c > 0 && c < m {
		c = m
	}
	return m, w, c
}

// drop forgets key. The caller holds l.mu.
func (l *Limiter) drop(key string) {
	delete(l.hits, key)
	if client, _, ok := strings.Cut(key, "|"); ok {
		delete(l.clients[client], key)
		if len(l.clients[client]) == 0 {
			delete(l.clients, client)
		}
	}
}

// Blocked reports whether key has used up its tries in the current window (S-RATE-1), or its client
// address has used up the tries of all names together (S-RATE-4). It counts nothing: before a password or code
// check use Attempt.
func (l *Limiter) Blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.blocked(key, l.now())
}

// blocked is Blocked. The caller holds l.mu.
func (l *Limiter) blocked(key string, now time.Time) bool {
	m, w, c := l.cfg()
	if h := l.hits[key]; h != nil {
		if now.Sub(h.first) > w {
			l.drop(key)
		} else if h.n >= m {
			return true
		}
	}
	client, _, ok := strings.Cut(key, "|")
	if !ok || c < 0 {
		return false
	}
	sum := 0
	for k, h := range l.clients[client] {
		if now.Sub(h.first) > w {
			l.drop(k)
			continue
		}
		if sum += h.n; sum >= c {
			return true
		}
	}
	return false
}

// Fail records one failed try. Do not call it for a try that Attempt counted.
func (l *Limiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.count(key, l.now())
}

// count adds one try to key. The caller holds l.mu.
func (l *Limiter) count(key string, now time.Time) *hit {
	_, w, _ := l.cfg()
	if l.hits == nil {
		l.hits, l.clients = map[string]*hit{}, map[string]map[string]*hit{}
	}
	h := l.hits[key]
	if h != nil && now.Sub(h.first) <= w {
		h.n++
	} else {
		h = &hit{n: 1, first: now}
		l.hits[key] = h
		if client, _, ok := strings.Cut(key, "|"); ok {
			if l.clients[client] == nil {
				l.clients[client] = map[string]*hit{}
			}
			l.clients[client][key] = h
		}
	}
	if len(l.hits) > 10000 {
		for k, h := range l.hits {
			if now.Sub(h.first) > w {
				l.drop(k)
			}
		}
	}
	return h
}

// Attempt is a try that Limiter.Attempt counted.
type Attempt struct {
	l   *Limiter
	key string
	h   *hit // nil after GiveBack
}

// Attempt checks key as Blocked does and counts the try, in one step (S-RATE-5). nil: blocked, nothing is
// counted, answer "too many tries". Call it before the password hash. Then:
//   - wrong password or code: nothing, the try is counted;
//   - signed in: Success(key);
//   - right password, second step still to come: nothing, the try stays counted (S-2FA-5);
//   - no answer about the password or code (an internal error, busy): GiveBack.
func (l *Limiter) Attempt(key string) *Attempt {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.blocked(key, now) {
		return nil
	}
	return &Attempt{l: l, key: key, h: l.count(key, now)}
}

// GiveBack takes this try out of the count, once. After a Success for the key or the end of the window it does
// nothing, so it never takes back another request's try.
func (a *Attempt) GiveBack() {
	a.l.mu.Lock()
	defer a.l.mu.Unlock()
	if a.h != nil && a.l.hits[a.key] == a.h {
		if a.h.n--; a.h.n == 0 {
			a.l.drop(a.key)
		}
	}
	a.h = nil
}

// Success clears the counter for key. The failures of other names from the same address stay (S-RATE-4).
func (l *Limiter) Success(key string) {
	l.mu.Lock()
	l.drop(key)
	l.mu.Unlock()
}
