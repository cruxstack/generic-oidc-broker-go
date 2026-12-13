package local

import (
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/cruxstack/generic-oidc-broker/internal/local/page"
	"github.com/cruxstack/generic-oidc-broker/internal/mockprovider"
)

var indexBody = template.Must(template.New("index").Parse(`
<h1>Local mode</h1>
<p class="meta">The broker, stand-ins for its identity providers, and an Amazon Cognito emulator, at <code>{{.PublicURL}}</code>.</p>

<h2>Try it</h2>
<div class="stack">
<a class="choice" href="/debug/login"><span>Broker debug page<small>Sign in through each broker provider, or through Cognito</small></span></a>
{{range .Pools}}{{range .Clients}}<a class="choice" href="{{.SignIn}}"><span>Cognito sign-in page for {{.ID}}<small>Redirects to {{.RedirectURI}}, which nothing may be serving</small></span></a>{{end}}{{end}}
</div>

<h2>Cognito user pools</h2>
{{range .Pools}}
<table>
<tr><th>Pool</th><td><code>{{.ID}}</code></td></tr>
<tr><th>Issuer</th><td><code>{{.Issuer}}</code></td></tr>
<tr><th>Metadata</th><td><a href="/{{.ID}}/.well-known/openid-configuration">openid-configuration</a>, <a href="/{{.ID}}/.well-known/jwks.json">jwks.json</a></td></tr>
<tr><th>API</th><td><code>POST {{$.PublicURL}}/</code> or plain HTTP on the same port</td></tr>
<tr><th>Clients</th><td>{{range .Clients}}<code>{{.ID}}</code> {{end}}</td></tr>
</table>
{{end}}

<h2>Broker providers</h2>
<table>{{range .Broker}}<tr><th>{{.}}</th><td><a href="/providers/{{.}}/.well-known/openid-configuration"><code>{{$.PublicURL}}/providers/{{.}}</code></a></td></tr>{{end}}</table>

<h2>Stand-in apps</h2>
<table>{{range .Apps}}<tr><th>{{.Provider}}</th><td>{{range .Apps}}{{.Name}}: <code>{{.ClientID}}</code><br>{{end}}</td></tr>{{end}}</table>

<h2>People</h2>
<table>{{range .People}}<tr><th>{{.Key}}</th><td>{{.Name}}</td><td>{{.Email}}</td></tr>{{end}}</table>
<p class="muted">Their IDs at each provider: <a href="/admin/people">/admin/people</a>. Other admin routes: <a href="/admin/">/admin/</a>.</p>
`))

type indexClient struct{ ID, SignIn, RedirectURI string }

type indexPool struct {
	ID, Issuer string
	Clients    []indexClient
}

type indexApps struct {
	Provider string
	Apps     []mockprovider.App
}

func (l *Local) index(w http.ResponseWriter, _ *http.Request) {
	s := l.current.Load()
	data := struct {
		PublicURL string
		Pools     []indexPool
		Broker    []string
		Apps      []indexApps
		People    []mockprovider.Person
	}{PublicURL: l.publicURL(), People: s.standins.People()}

	for _, p := range l.cfg.Cognito.Pools {
		pool := indexPool{ID: p.ID, Issuer: cognitoIssuer(p.ID)}
		for _, c := range p.Clients {
			redirect := "http://localhost:3000/callback"
			if len(c.CallbackURLs) > 0 {
				redirect = c.CallbackURLs[0]
			}
			query := url.Values{"client_id": {c.ClientID}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {"openid email profile"}}
			if c.ClientSecret == "" {
				pool.Clients = append(pool.Clients, indexClient{c.ClientID, "/oauth2/authorize?" + query.Encode(), redirect})
			} else {
				pool.Clients = append(pool.Clients, indexClient{ID: c.ClientID})
			}
		}
		data.Pools = append(data.Pools, pool)
	}
	for _, p := range l.cfg.Broker.Providers {
		data.Broker = append(data.Broker, p.Name)
	}
	for _, provider := range mockprovider.Providers {
		if apps := l.cfg.Apps[provider]; len(apps) > 0 {
			data.Apps = append(data.Apps, indexApps{provider, slices.Clone(apps)})
		}
	}
	page.RenderWide(w, http.StatusOK, "Amazon Cognito and the identity providers", "Local mode", indexBody, data)
}

func cognitoIssuer(poolID string) string {
	region, _, _ := strings.Cut(poolID, "_")
	return "https://cognito-idp." + region + ".amazonaws.com/" + poolID
}
