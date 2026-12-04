package mcpauthz

import (
	"container/list"
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	cmn "github.com/loxilb-io/loxilb/common"
	"github.com/loxilb-io/loxilb/pkg/jwtauth"
)

type Verifier interface {
	VerifyMCP([]byte, string, string) (*jwtauth.Claims, error)
}
type Request struct {
	ProfileID                                       uint32
	Bearer, Method, Tool, RequestID, Listener, Rule string
}
type Decision struct {
	Code            Code
	Subject, Tenant string
	TokenExpiry     time.Time
	Backend         BackendToken
	RetryAfter      int
}
type snapshot struct {
	grant           Grant
	subject, tenant string
	exp, until      time.Time
}
type entry struct {
	key  [32]byte
	snap snapshot
}
type flight struct {
	key     [32]byte
	bearer  string
	waiters int
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	queued  *list.Element
	result  snapshot
	code    Code
}
type generation struct {
	cfg              cmn.MCPAuthzProviderConfig
	provider         Provider
	id               uint64
	resources        []string
	ctx              context.Context
	cancel           context.CancelFunc
	wake             *sync.Cond
	queue, lru       list.List
	cache            map[[32]byte]*list.Element
	flights          map[[32]byte]*flight
	pending, running int
}

// Engine owns application-local provider generations. Configuration methods receive validated P2 records.
type Engine struct {
	mu          sync.Mutex
	verifier    Verifier
	now         func() time.Time
	providers   map[string]*generation
	profiles    map[uint32]cmn.MCPProfileConfig
	credentials map[string]*credential
	serial      uint64
	closed      bool
	obs         Observer
}

func New(v Verifier, now func() time.Time, o Observer) *Engine {
	if now == nil {
		now = time.Now
	}
	return &Engine{verifier: v, now: now, obs: o, providers: map[string]*generation{}, profiles: map[uint32]cmn.MCPProfileConfig{}, credentials: map[string]*credential{}}
}
func (e *Engine) resources(name string) []string {
	m := map[string]bool{}
	for _, p := range e.profiles {
		if p.AuthzProvider == name {
			m[p.Resource] = true
		}
	}
	return slices.Sorted(maps.Keys(m))
}
func (e *Engine) replace(c cmn.MCPAuthzProviderConfig, p Provider) {
	if old := e.providers[c.Name]; old != nil {
		old.cancel()
		old.wake.Broadcast()
	}
	e.serial++
	ctx, cancel := context.WithCancel(context.Background())
	g := &generation{cfg: c, provider: p, id: e.serial, resources: e.resources(c.Name), ctx: ctx, cancel: cancel, wake: sync.NewCond(&e.mu), cache: map[[32]byte]*list.Element{}, flights: map[[32]byte]*flight{}}
	e.providers[c.Name] = g
	e.state(g)
	for i := int32(0); i < c.MaxConcurrentLookups; i++ {
		go e.worker(g)
	}
}
func (e *Engine) SetProvider(c cmn.MCPAuthzProviderConfig, p Provider) error {
	if err := c.Validate(true); err != nil {
		return err
	}
	if p == nil {
		return Unavailable
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return Unavailable
	}
	e.replace(c, p)
	return nil
}
func (e *Engine) DeleteProvider(name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if g := e.providers[name]; g != nil {
		if e.obs != nil {
			e.obs.State(name, 0, 0, 0)
		}
		delete(e.providers, name)
		g.cancel()
		g.wake.Broadcast()
	}
}
func (e *Engine) SetProfile(id uint32, p cmn.MCPProfileConfig) {
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.profiles[id]
	p.ToolScopes = maps.Clone(p.ToolScopes)
	e.profiles[id] = p
	e.updateResources(old.AuthzProvider, p.AuthzProvider)
}
func (e *Engine) DeleteProfile(id uint32) {
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.profiles[id]
	delete(e.profiles, id)
	e.updateResources(old.AuthzProvider)
}
func (e *Engine) updateResources(names ...string) {
	for _, name := range names {
		if g := e.providers[name]; g != nil && !slices.Equal(g.resources, e.resources(name)) {
			e.replace(g.cfg, g.provider)
		}
	}
}

// SetCredential installs an initial credential on demand. On OAuth replacement
// the old credential remains available until the candidate acquires a token.
func (e *Engine) SetCredential(m cmn.MCPCredentialMetadata, secret string) error {
	e.mu.Lock()
	old := e.credentials[m.Name]
	e.mu.Unlock()
	var c *credential
	observe := func(ok bool, expiry time.Time) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.obs != nil && e.credentials[m.Name] == c {
			e.obs.Refresh(m.Name, ok, expiry)
		}
	}
	var err error
	c, err = newCredential(m, secret, e.now, observe)
	if err != nil {
		return err
	}
	if old != nil && m.Type == cmn.MCPCredentialOAuth {
		timeout := time.Duration(cmn.DefaultMCPAuthzProvider().LookupTimeout) * time.Millisecond
		r := c.start(timeout)
		<-r.done
		if !r.ok {
			c.close()
			e.mu.Lock()
			if e.obs != nil && e.credentials[m.Name] == old {
				token, _ := old.peek()
				e.obs.Refresh(m.Name, false, token.ExpiresAt)
			}
			e.mu.Unlock()
			return CredentialUnavailable
		}
	}
	e.mu.Lock()
	if e.closed || e.credentials[m.Name] != old {
		e.mu.Unlock()
		c.close()
		return CredentialUnavailable
	}
	e.credentials[m.Name] = c
	if old != nil && m.Type == cmn.MCPCredentialOAuth && e.obs != nil {
		token, _ := c.peek()
		e.obs.Refresh(m.Name, true, token.ExpiresAt)
	}
	e.mu.Unlock()
	if old != nil {
		old.close()
	}
	return nil
}

func (e *Engine) DeleteCredential(name string) {
	e.mu.Lock()
	c := e.credentials[name]
	delete(e.credentials, name)
	e.mu.Unlock()
	if c != nil {
		c.close()
	}
}
func (e *Engine) Close() {
	e.mu.Lock()
	e.closed = true
	for _, g := range e.providers {
		g.cancel()
		g.wake.Broadcast()
	}
	clear(e.providers)
	credentials := e.credentials
	e.credentials = map[string]*credential{}
	e.mu.Unlock()
	for _, c := range credentials {
		c.close()
	}
}
func need(p cmn.MCPProfileConfig, r Request) (string, Code) {
	switch r.Method {
	case "initialize", "notifications/initialized", "ping", "tools/list":
		return "", Allowed
	case "tools/call":
		if scope := p.ToolScopes[r.Tool]; scope != "" {
			return scope, Allowed
		}
		return "", ToolDenied
	default:
		return "", MethodDenied
	}
}
func (e *Engine) evaluate(r Request, g *generation, s snapshot) (Decision, *credential) {
	d := Decision{Subject: s.subject, Tenant: s.tenant, TokenExpiry: s.exp}
	if !e.now().Before(s.exp) {
		d.Code = Expired
		return d, nil
	}
	p, ok := e.profiles[r.ProfileID]
	if !ok || r.ProfileID == 0 {
		d.Code = Unmapped
		return d, nil
	}
	if e.providers[p.AuthzProvider] != g {
		d.Code = Unavailable
		d.RetryAfter = 1
		return d, nil
	}
	scope, code := need(p, r)
	if code != Allowed {
		d.Code = code
		return d, nil
	}
	id := s.grant.IDs[p.Resource]
	scopes := s.grant.Scopes[id]
	if id == "" || len(scopes) == 0 || scope != "" && !scopes[scope] {
		d.Code = ToolDenied
		return d, nil
	}
	if p.UpstreamCredential != "" {
		c := e.credentials[p.UpstreamCredential]
		if c == nil {
			d.Code = CredentialUnavailable
			return d, nil
		}
		token, ok := c.peek()
		if !ok {
			d.Code = NeedAsync
			return d, c
		}
		d.Backend = token
	}
	return d, nil
}
func (e *Engine) inspect(r Request) (Decision, *generation, snapshot, bool) {
	p, ok := e.profiles[r.ProfileID]
	if !ok || r.ProfileID == 0 {
		return Decision{Code: Unmapped}, nil, snapshot{}, false
	}
	g := e.providers[p.AuthzProvider]
	if _, code := need(p, r); code != Allowed {
		return Decision{Code: code}, g, snapshot{}, false
	}
	if g == nil {
		return Decision{Code: Unavailable}, nil, snapshot{}, false
	}
	if r.Bearer == "" {
		return Decision{Code: Missing}, g, snapshot{}, false
	}
	if len(r.Bearer) > jwtauth.MaxTokenBytes {
		return Decision{Code: Invalid}, g, snapshot{}, false
	}
	key := sha256.Sum256([]byte(r.Bearer))
	if el := g.cache[key]; el != nil {
		s := el.Value.(entry).snap
		if e.now().Before(s.until) {
			g.lru.MoveToFront(el)
			d, _ := e.evaluate(r, g, s)
			return d, g, s, true
		}
		g.lru.Remove(el)
		delete(g.cache, key)
		e.state(g)
	}
	return Decision{Code: NeedAsync}, g, snapshot{}, false
}

// Authorize performs only in-memory checks. Submit handles NeedAsync after mailbox reservation.
func (e *Engine) Authorize(r Request) Decision {
	e.mu.Lock()
	defer e.mu.Unlock()
	d, g, _, _ := e.inspect(r)
	if d.Code != NeedAsync {
		e.record(r, g, d, "hit")
	}
	return d
}

// Submit returns a single buffered completion. Cancellation releases this request's pending slot.
func (e *Engine) Submit(ctx context.Context, r Request) <-chan Decision {
	out := make(chan Decision, 1)
	e.mu.Lock()
	defer e.mu.Unlock()
	d, g, s, hit := e.inspect(r)
	path := "lookup"
	if hit {
		path = "hit"
	}
	if d.Code != NeedAsync {
		e.record(r, g, d, path)
		out <- d
		close(out)
		return out
	}
	if g.pending >= int(g.cfg.MaxPending) {
		d = Decision{Code: Busy, RetryAfter: 1}
		e.record(r, g, d, path)
		out <- d
		close(out)
		return out
	}
	g.pending++
	e.state(g)
	var f *flight
	if !hit {
		key := sha256.Sum256([]byte(r.Bearer))
		f = g.flights[key]
		if f == nil {
			fc, cancel := context.WithCancel(g.ctx)
			f = &flight{key: key, bearer: r.Bearer, ctx: fc, cancel: cancel, done: make(chan struct{})}
			g.flights[key] = f
			f.queued = g.queue.PushBack(f)
			g.wake.Signal()
		}
		f.waiters++
	}
	timeout := time.Duration(g.cfg.LookupTimeout) * time.Millisecond
	wait, cancel := context.WithTimeout(ctx, timeout)
	r.Bearer = ""
	go func() {
		defer cancel()
		if f != nil {
			select {
			case <-f.done:
			case <-wait.Done():
			case <-g.ctx.Done():
			}
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		defer func() { g.pending--; e.state(g); e.record(r, g, d, path); out <- d; close(out) }()
		if f != nil {
			f.waiters--
			if f.waiters == 0 {
				f.cancel()
				if f.queued != nil {
					g.queue.Remove(f.queued)
					f.queued = nil
					f.bearer = ""
				}
				if g.flights[f.key] == f {
					delete(g.flights, f.key)
				}
			}
		}
		if g.ctx.Err() != nil {
			d = Decision{Code: Unavailable, RetryAfter: 1}
			return
		}
		if wait.Err() != nil {
			d = Decision{Code: Unavailable}
			return
		}
		if f != nil {
			if f.code != Allowed {
				d = Decision{Code: f.code, Subject: f.result.subject, Tenant: f.result.tenant, TokenExpiry: f.result.exp}
				return
			}
			s = f.result
		}
		for attempt := 0; ; attempt++ {
			var c *credential
			d, c = e.evaluate(r, g, s)
			if c == nil {
				return
			}
			if attempt >= 2 {
				d.Code = CredentialUnavailable
				return
			}
			refresh := c.start(timeout)
			e.mu.Unlock()
			select {
			case <-refresh.done:
			case <-wait.Done():
			case <-g.ctx.Done():
			}
			e.mu.Lock()
			if wait.Err() != nil {
				d.Code = CredentialUnavailable
				return
			}
			if g.ctx.Err() != nil {
				d.Code = Unavailable
				d.RetryAfter = 1
				return
			}
			var current *credential
			d, current = e.evaluate(r, g, s)
			if current == nil {
				return
			}
			if current == c && !refresh.ok {
				d.Code = CredentialUnavailable
				return
			}
		}

	}()
	return out
}
func (e *Engine) worker(g *generation) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for {
		for g.ctx.Err() == nil && g.queue.Len() == 0 {
			g.wake.Wait()
		}
		if g.ctx.Err() != nil {
			return
		}
		el := g.queue.Front()
		f := el.Value.(*flight)
		g.queue.Remove(el)
		f.queued = nil
		bearer := f.bearer
		f.bearer = ""
		g.running++
		e.state(g)
		start := e.now()
		e.mu.Unlock()
		ctx, cancel := context.WithTimeout(f.ctx, time.Duration(g.cfg.LookupTimeout)*time.Millisecond)
		s, code := e.lookup(ctx, g, bearer, start)
		timedout := errors.Is(ctx.Err(), context.DeadlineExceeded)
		if ctx.Err() != nil {
			code = Unavailable
		}
		cancel()
		e.mu.Lock()
		g.running--
		if e.obs != nil {
			e.obs.Lookup(g.cfg.Name, code, timedout, e.now().Sub(start))
		}
		if g.flights[f.key] == f {
			delete(g.flights, f.key)
		}
		if code == Allowed && f.ctx.Err() == nil && e.now().Before(s.until) && len(s.grant.IDs) > 0 {
			el := g.lru.PushFront(entry{f.key, s})
			g.cache[f.key] = el
			if g.lru.Len() > int(g.cfg.MaxSnapshots) {
				old := g.lru.Back()
				delete(g.cache, old.Value.(entry).key)
				g.lru.Remove(old)
			}
		}
		f.result, f.code = s, code
		e.state(g)
		close(f.done)
		f.cancel()
	}
}
func (e *Engine) lookup(ctx context.Context, g *generation, bearer string, start time.Time) (snapshot, Code) {
	claims, err := e.verifier.VerifyMCP([]byte(bearer), g.cfg.JWTAuthProfile, g.cfg.Audience)
	if err != nil {
		var v *jwtauth.VerdictError
		if errors.As(err, &v) {
			switch v.Code {
			case jwtauth.CodeMissingToken:
				return snapshot{}, Missing
			case jwtauth.CodeTokenExpired:
				return snapshot{}, Expired
			case jwtauth.CodeInvalidToken:
				return snapshot{}, Invalid
			}
		}
		return snapshot{}, Unavailable
	}
	if claims == nil || claims.Subject == "" {
		return snapshot{}, Invalid
	}
	if !e.now().Before(claims.ExpiresAt) {
		return snapshot{}, Expired
	}
	s := snapshot{subject: claims.Subject, tenant: claims.Tenant, exp: claims.ExpiresAt}
	grant, err := g.provider.Permissions(ctx, bearer, g.resources)
	if err != nil {
		switch {
		case errors.Is(err, Invalid):
			if !e.now().Before(s.exp) {
				return s, Expired
			}
			return s, Invalid
		case errors.Is(err, ToolDenied):
			return s, ToolDenied
		default:
			return s, Unavailable
		}
	}
	until := start.Add(time.Duration(g.cfg.SnapshotTTL) * time.Second)
	if claims.ExpiresAt.Before(until) {
		until = claims.ExpiresAt
	}
	if len(grant.IDs) == 0 {
		return s, ToolDenied
	}
	s.grant, s.until = grant, until
	return s, Allowed
}
