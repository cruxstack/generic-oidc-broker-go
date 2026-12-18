package handler

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gorilla/securecookie"
)

const (
	flowCookieName = "oidc_broker_flow"
	// postFlowCookieName keeps sign-ins with providers that return users
	// with a cross-site POST, which needs a SameSite=None cookie.
	postFlowCookieName = "oidc_broker_post_flow"
	// hostCookiePrefix is added to the names over HTTPS. Browsers only
	// accept a __Host- cookie from the host itself, so a sibling subdomain
	// can't plant a sign-in in the user's browser.
	hostCookiePrefix = "__Host-"
	// flowTTL is how long a user has to finish signing in at the provider.
	flowTTL = 10 * time.Minute
	// maxPendingFlows bounds how many sign-ins one browser can have in
	// progress at once, for example in several tabs. The oldest is dropped
	// first. Fewer are kept when their requests are too large to fit in the
	// cookie together.
	maxPendingFlows = 3
	// maxCookieLength is browsers' limit for a cookie's name and value.
	maxCookieLength = 4096
)

// errFlowTooLarge means an authorization request does not fit in the flow
// cookie even on its own.
var errFlowTooLarge = errors.New("the authorization request is too large for the sign-in cookie")

// flowCookie keeps authorization requests in progress in an encrypted,
// authenticated cookie while the user signs in at the provider. Requests are
// keyed by the state parameter sent to the provider, so a callback can only
// complete a sign-in started in the same browser.
type flowCookie struct {
	name     string
	codec    *securecookie.SecureCookie
	secure   bool
	sameSite http.SameSite
	now      func() time.Time
}

// pendingFlows maps provider state values to authorization requests.
type pendingFlows map[string]authorizationRequest

// newFlowCookie returns a flow cookie. A crossSite cookie reaches callbacks
// that providers POST from their own site. Over HTTPS it is SameSite=None,
// which browsers refuse over plain HTTP, where it stays Lax: enough when the
// provider is on the same site, as stand-ins are.
func newFlowCookie(secret string, secure, crossSite bool) (*flowCookie, error) {
	hashKey, err := hkdf.Key(sha256.New, []byte(secret), nil, "oidc-broker flow cookie authentication", 32)
	if err != nil {
		return nil, fmt.Errorf("deriving cookie authentication key: %w", err)
	}
	blockKey, err := hkdf.Key(sha256.New, []byte(secret), nil, "oidc-broker flow cookie encryption", 32)
	if err != nil {
		return nil, fmt.Errorf("deriving cookie encryption key: %w", err)
	}
	codec := securecookie.New(hashKey, blockKey).
		MaxAge(int(flowTTL.Seconds())).
		// save and load enforce maxValueLength instead, so that add can make
		// room by dropping older sign-ins.
		MaxLength(0).
		SetSerializer(securecookie.JSONEncoder{})
	name, sameSite := flowCookieName, http.SameSiteLaxMode
	if crossSite {
		name = postFlowCookieName
		if secure {
			sameSite = http.SameSiteNoneMode
		}
	}
	if secure {
		name = hostCookiePrefix + name
	}
	return &flowCookie{name: name, codec: codec, secure: secure, sameSite: sameSite, now: time.Now}, nil
}

// maxValueLength is the longest cookie value browsers accept.
func (f *flowCookie) maxValueLength() int {
	return maxCookieLength - len(f.name) - len("=")
}

// add stores req under state. Older requests are dropped, oldest first, to
// stay within maxPendingFlows and the cookie size limit. It returns
// errFlowTooLarge if req does not fit in the cookie on its own.
func (f *flowCookie) add(w http.ResponseWriter, r *http.Request, state string, req authorizationRequest) error {
	flows := f.load(r)
	for len(flows) >= maxPendingFlows {
		delete(flows, flows.oldest())
	}
	for {
		flows[state] = req
		err := f.save(w, flows)
		if !errors.Is(err, errFlowTooLarge) {
			return err
		}
		delete(flows, state)
		if len(flows) == 0 {
			return errFlowTooLarge
		}
		delete(flows, flows.oldest())
	}
}

// take removes and returns the request stored under state.
func (f *flowCookie) take(w http.ResponseWriter, r *http.Request, state string) (authorizationRequest, bool, error) {
	flows := f.load(r)
	req, ok := flows[state]
	if !ok || state == "" {
		return authorizationRequest{}, false, nil
	}
	delete(flows, state)
	return req, true, f.save(w, flows)
}

// load returns the unexpired requests in the cookie. A missing, oversized,
// expired or tampered cookie yields none.
func (f *flowCookie) load(r *http.Request) pendingFlows {
	flows := pendingFlows{}
	cookie, err := r.Cookie(f.name)
	if err != nil || len(cookie.Value) > f.maxValueLength() ||
		f.codec.Decode(f.name, cookie.Value, &flows) != nil {
		return pendingFlows{}
	}
	for state, req := range flows {
		if f.now().Sub(req.CreatedAt) > flowTTL {
			delete(flows, state)
		}
	}
	return flows
}

// save writes flows to the cookie, deleting it if there are none. If they do
// not fit, it returns errFlowTooLarge and writes nothing.
func (f *flowCookie) save(w http.ResponseWriter, flows pendingFlows) error {
	cookie := &http.Cookie{
		Name:     f.name,
		Path:     "/",
		HttpOnly: true,
		Secure:   f.secure,
		// Lax lets the cookie accompany the provider's top-level redirect
		// back to the callback, and None its cross-site POST. Either way the
		// callback's state must match a sign-in in the cookie.
		SameSite: f.sameSite,
	}
	if len(flows) == 0 {
		cookie.MaxAge = -1
	} else {
		value, err := f.codec.Encode(f.name, flows)
		if err != nil {
			return fmt.Errorf("encoding sign-in cookie: %w", err)
		}
		if len(value) > f.maxValueLength() {
			return errFlowTooLarge
		}
		cookie.Value = value
		cookie.MaxAge = int(flowTTL.Seconds())
	}
	http.SetCookie(w, cookie)
	return nil
}

// oldest returns the state of the earliest request.
func (p pendingFlows) oldest() string {
	var oldest string
	for state, req := range p {
		if oldest == "" || req.CreatedAt.Before(p[oldest].CreatedAt) {
			oldest = state
		}
	}
	return oldest
}
