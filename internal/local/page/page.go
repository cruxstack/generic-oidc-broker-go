// Package page renders local mode's HTML pages. Every page carries a banner
// that says it is a local stand-in.
package page

import (
	"bytes"
	"html/template"
	"log/slog"
	"net/http"
)

// csp allows the pages' inline styles, the auto-submitting form of a
// form_post response, and nothing else.
const csp = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data: https:; base-uri 'none'; frame-ancestors 'none'"

var layout = template.Must(template.New("layout").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{{.Title}} (local stand-in)</title>
<style>
  :root { color-scheme: light dark; --muted: #6b7280; --border: #d4d4d8; --accent: #2563eb; }
  * { box-sizing: border-box; }
  body { font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; max-width: 40rem; margin: 2rem auto; padding: 0 1rem; }
  .banner { border: 1px solid #d4a017; background: #fff7d6; color: #3f3000; border-radius: 6px; padding: .5rem .75rem; font-size: 13px; margin-bottom: 1.25rem; }
  h1 { font-size: 20px; margin: 0 0 .25rem; } h2 { font-size: 16px; margin: 1.5rem 0 .5rem; }
  .muted, small { color: var(--muted); }
  button.choice { display: block; width: 100%; margin: .4rem 0; padding: .65rem .8rem; text-align: left; font: inherit; border: 1px solid var(--border); border-radius: 6px; background: Canvas; color: CanvasText; cursor: pointer; }
  button.choice:hover, a.choice:hover { border-color: var(--accent); }
  button.choice small, a.choice small { display: block; }
  a.choice { display: block; margin: .4rem 0; padding: .65rem .8rem; border: 1px solid var(--border); border-radius: 6px; text-decoration: none; color: inherit; }
  fieldset { border: 1px solid var(--border); border-radius: 6px; margin: 1rem 0; }
  label { display: block; margin: .3rem 0; }
  input[type=text], input[type=email] { font: inherit; width: 100%; padding: .4rem .5rem; }
  button { font: inherit; padding: .45rem .8rem; cursor: pointer; }
  table { border-collapse: collapse; width: 100%; font-size: 13px; } td, th { text-align: left; padding: .25rem .5rem .25rem 0; vertical-align: top; }
  pre { white-space: pre-wrap; overflow-wrap: anywhere; font-size: 12px; border: 1px solid var(--border); border-radius: 6px; padding: .5rem; }
  code { overflow-wrap: anywhere; }
</style>
</head>
<body>
<div class="banner" data-testid="local-banner">Local stand-in for development. This is not {{.Service}}, and nobody here is a real person.</div>
{{.Body}}
</body>
</html>
`))

// Render writes a page. service names what the page stands in for, such as
// "Amazon Cognito" or "Google". body is executed with data.
func Render(w http.ResponseWriter, status int, service, title string, body *template.Template, data any) {
	var content bytes.Buffer
	if err := body.Execute(&content, data); err != nil {
		slog.Error("rendering page", "page", body.Name(), "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	var out bytes.Buffer
	if err := layout.Execute(&out, struct {
		Service, Title string
		Body           template.HTML
	}{service, title, template.HTML(content.String())}); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(out.Bytes())
}

var errorBody = template.Must(template.New("error").Parse(`<h1>{{.Title}}</h1><p>{{.Detail}}</p>`))

// Error renders an error page.
func Error(w http.ResponseWriter, status int, service, title, detail string) {
	Render(w, status, service, title, errorBody, struct{ Title, Detail string }{title, detail})
}
