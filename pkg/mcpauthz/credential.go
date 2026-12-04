package mcpauthz

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	cmn "github.com/loxilb-io/loxilb/common"
)

// BackendToken is transient request material. ExpiresAt is zero for static tokens.
type BackendToken struct {
	Value     string
	ExpiresAt time.Time
}
type refresh struct {
	done chan struct{}
	ok   bool
}

type credential struct {
	meta       cmn.MCPCredentialMetadata
	secret     string
	client     *http.Client
	ctx        context.Context
	cancel     context.CancelFunc
	now        func() time.Time
	observe    func(bool, time.Time)
	mu         sync.Mutex
	token      BackendToken
	active     *refresh
	timer      *time.Timer
	retryDelay time.Duration
}

func newCredential(m cmn.MCPCredentialMetadata, secret string, now func() time.Time, observe func(bool, time.Time)) (*credential, error) {
	if err := m.Validate(false); err != nil {
		return nil, err
	}
	if secret == "" {
		return nil, CredentialUnavailable
	}
	c := &credential{meta: m, secret: secret, now: now, observe: observe}
	if m.Type == cmn.MCPCredentialBearer {
		if !cmn.ValidMCPBearer(secret) {
			return nil, CredentialUnavailable
		}
		c.token = BackendToken{Value: secret}
	} else {
		client, err := endpointClient(m.TokenEndpoint, m.CAPath, 0)
		if err != nil {
			return nil, err
		}
		c.client = client
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	return c, nil
}
func (c *credential) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cancel()
	if c.timer != nil {
		c.timer.Stop()
	}
	if c.client != nil {
		c.client.CloseIdleConnections()
	}
}
func (c *credential) peek() (BackendToken, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token, c.ctx.Err() == nil && c.token.Value != "" && (c.token.ExpiresAt.IsZero() || c.now().Before(c.token.ExpiresAt))
}
func (c *credential) start(timeout time.Duration) *refresh {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.startLocked(timeout)
}

func (c *credential) startLocked(timeout time.Duration) *refresh {
	if c.active != nil {
		return c.active
	}
	f := &refresh{done: make(chan struct{})}
	if c.ctx.Err() != nil {
		close(f.done)
		return f
	}
	c.active = f
	go c.fetch(f, timeout)
	return f
}
func (c *credential) fetch(f *refresh, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(c.ctx, timeout)
	defer cancel()
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.meta.ClientID}, "client_secret": {c.secret}}
	if c.meta.Scope != "" {
		form.Set("scope", c.meta.Scope)
	}
	start := c.now()
	status, body, err := postForm(ctx, c.client, c.meta.TokenEndpoint, "", form, 64*1024)
	var res struct {
		Access  string `json:"access_token"`
		Seconds int64  `json:"expires_in"`
		Type    string `json:"token_type"`
	}
	valid := err == nil && status == 200 && json.Unmarshal(body, &res) == nil && res.Access != "" && cmn.ValidMCPBearer(res.Access) && strings.EqualFold(res.Type, "Bearer") && res.Seconds > 0 && res.Seconds <= int64((1<<63-1)/time.Second)
	c.mu.Lock()
	defer close(f.done)
	c.active = nil
	if c.ctx.Err() != nil {
		c.mu.Unlock()
		return
	}
	expiry := start.Add(time.Duration(res.Seconds) * time.Second)
	now := c.now()
	var delay time.Duration
	if valid && now.Before(expiry) {
		f.ok = true
		c.retryDelay = 0
		c.token = BackendToken{res.Access, expiry}
		remaining := expiry.Sub(now)
		delay = remaining - time.Minute
		if delay <= 0 {
			delay = remaining / 2
		}
	} else if remaining := c.token.ExpiresAt.Sub(now); remaining > 0 {
		if c.retryDelay == 0 {
			c.retryDelay = 5 * time.Second
		} else {
			c.retryDelay = min(2*c.retryDelay, time.Minute)
		}
		delay = min(c.retryDelay, remaining)
	}
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if delay > 0 {
		var timer *time.Timer
		timer = time.AfterFunc(delay, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.timer == timer && c.ctx.Err() == nil && c.now().Before(c.token.ExpiresAt) {
				c.startLocked(timeout)
			}
		})
		c.timer = timer
	}
	currentExpiry := c.token.ExpiresAt
	c.mu.Unlock()
	c.observe(f.ok, currentExpiry)
}
