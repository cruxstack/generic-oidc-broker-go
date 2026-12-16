// Package page renders local mode's HTML pages: a card on a tinted ground,
// headed by a banner that says it is a local stand-in. Pages follow the
// system's light or dark setting.
package page

import (
	"bytes"
	"fmt"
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
  :root { color-scheme: light dark; --ground: #f4f4f5; --card: #fff; --line: #e4e4e7; --strong-line: #a1a1aa; --input-line: #d4d4d8; --text: #18181b; --muted: #52525b; --soft: #fafafa; --tile: #f4f4f5; --band: #fef3c7; --band-line: #fde68a; --band-text: #713f12; --tag: #92400e; --tag-text: #fff; --focus: #1d4ed8; --primary: #18181b; --primary-text: #fff; --error: #b91c1c; --error-bg: #fee2e2;
    --av0: #dbeafe; --av0-text: #1e3a8a; --av1: #dcfce7; --av1-text: #14532d; --av2: #fae8ff; --av2-text: #701a75; --av3: #ffedd5; --av3-text: #7c2d12; --av4: #ccfbf1; --av4-text: #134e4a; }
  @media (prefers-color-scheme: dark) { :root { --ground: #0f0f11; --card: #18181b; --line: #2e2e33; --strong-line: #71717a; --input-line: #3f3f46; --text: #f4f4f5; --muted: #a1a1aa; --soft: #202024; --tile: #27272a; --band: #422006; --band-line: #713f12; --band-text: #fde68a; --tag: #fbbf24; --tag-text: #422006; --focus: #60a5fa; --primary: #f4f4f5; --primary-text: #18181b; --error: #fca5a5; --error-bg: #450a0a;
    --av0: #1e3a8a; --av0-text: #dbeafe; --av1: #14532d; --av1-text: #dcfce7; --av2: #701a75; --av2-text: #fae8ff; --av3: #7c2d12; --av3-text: #ffedd5; --av4: #134e4a; --av4-text: #ccfbf1; } }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; padding: 64px 16px; background: var(--ground); color: var(--text); font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
  main { max-width: 26rem; margin: 0 auto; background: var(--card); border: 1px solid var(--line); border-radius: 14px; overflow: hidden; box-shadow: 0 1px 2px rgb(0 0 0 / .04), 0 8px 24px rgb(0 0 0 / .05); }
  main.wide { max-width: 48rem; }
  .banner { display: flex; align-items: center; gap: 10px; margin: 0; padding: 8px 24px; background: var(--band); border-bottom: 1px solid var(--band-line); color: var(--band-text); font-size: 12.5px; }
  .banner b { flex: none; background: var(--tag); color: var(--tag-text); font-size: 11px; letter-spacing: .05em; border-radius: 4px; padding: 1px 6px; }
  .content { padding: 24px; }
  h1 { margin: 0; font-size: 20px; font-weight: 650; } h2 { font-size: 15px; margin: 24px 0 8px; }
  .meta { margin: 2px 0 20px; font-size: 13px; } .muted, small, .meta, .note { color: var(--muted); } .note { font-size: 12.5px; margin: 4px 0 0; text-align: center; }
  a { color: var(--focus); }
  code { font: 12.5px ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; }
  .stack { display: flex; flex-direction: column; gap: 8px; }
  .choice { display: flex; align-items: center; gap: 12px; width: 100%; margin: 0; padding: 10px 12px; border: 1px solid var(--line); border-radius: 10px; background: var(--card); color: inherit; font: inherit; text-align: left; text-decoration: none; cursor: pointer; }
  .choice:hover { border-color: var(--strong-line); background: var(--soft); }
  .choice > span:not(.tile, .avatar, .pill) { flex: 1; font-weight: 500; } .choice small { display: block; font-size: 13px; font-weight: 400; }
  .tile, .avatar, .plus, .icon { flex: none; display: grid; place-items: center; font-size: 13px; font-weight: 600; }
  .tile { width: 28px; height: 28px; border-radius: 7px; background: var(--tile); }
  .avatar, .plus { width: 36px; height: 36px; border-radius: 50%; }
  .av0 { background: var(--av0); color: var(--av0-text); } .av1 { background: var(--av1); color: var(--av1-text); } .av2 { background: var(--av2); color: var(--av2-text); } .av3 { background: var(--av3); color: var(--av3-text); } .av4 { background: var(--av4); color: var(--av4-text); }
  .pill { font-size: 12px; color: var(--muted); }
  .check { display: flex; align-items: center; gap: 10px; font-size: 14px; padding: 0 0 8px; cursor: pointer; }
  details { border: 1px dashed var(--input-line); border-radius: 10px; }
  summary { list-style: none; display: flex; align-items: center; gap: 12px; padding: 10px 12px; font-weight: 500; cursor: pointer; } summary::-webkit-details-marker { display: none; }
  .plus { border: 1px dashed var(--strong-line); color: var(--muted); font-size: 18px; font-weight: 400; } .plus::before { content: "+"; } details[open] .plus::before { content: "\2212"; }
  .fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; padding: 0 12px; }
  .field { display: flex; flex-direction: column; gap: 4px; font-size: 13px; font-weight: 500; }
  input[type=text], input[type=email] { width: 100%; font: inherit; font-size: 14px; padding: 7px 10px; border: 1px solid var(--input-line); border-radius: 8px; background: var(--card); color: var(--text); }
  details .note { text-align: left; padding: 0 12px; } details .button { margin: 10px 12px 12px; }
  .button { font: inherit; font-size: 14px; font-weight: 500; padding: 8px 14px; border: 1px solid var(--input-line); border-radius: 10px; background: var(--card); color: var(--text); cursor: pointer; }
  .button.primary { background: var(--primary); border-color: var(--primary); color: var(--primary-text); } .button.full { width: 100%; margin-top: 12px; }
  .default { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
  :focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
  .foot { margin: 24px -24px -24px; padding: 12px 24px; border-top: 1px solid var(--line); background: var(--soft); font-size: 12.5px; color: var(--muted); }
  .error { display: flex; gap: 14px; align-items: flex-start; } .error p { margin: 4px 0 0; }
  .icon { width: 36px; height: 36px; border-radius: 50%; background: var(--error-bg); color: var(--error); font-size: 18px; }
  table { border-collapse: collapse; width: 100%; font-size: 13px; } td, th { text-align: left; padding: 4px 8px 4px 0; vertical-align: top; }
  pre { white-space: pre-wrap; overflow-wrap: anywhere; font-size: 12px; border: 1px solid var(--line); border-radius: 6px; padding: .5rem; }
  @media (max-width: 480px) { body { padding: 16px 8px; } .fields { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<main{{if .Wide}} class="wide"{{end}}>
<p class="banner" data-testid="local-banner"><b>LOCAL</b><span>Stand-in for {{.Service}}. Nobody here is a real person.</span></p>
<div class="content">
{{.Body}}
</div>
</main>
</body>
</html>
`))

// Render writes a page. service names what the page stands in for, such as
// "Amazon Cognito" or "Google". body is executed with data.
func Render(w http.ResponseWriter, status int, service, title string, body *template.Template, data any) {
	render(w, status, service, title, false, body, data)
}

// RenderWide writes a page, like Render, for content wider than a sign-in
// form.
func RenderWide(w http.ResponseWriter, status int, service, title string, body *template.Template, data any) {
	render(w, status, service, title, true, body, data)
}

func render(w http.ResponseWriter, status int, service, title string, wide bool, body *template.Template, data any) {
	var content bytes.Buffer
	if err := body.Execute(&content, data); err != nil {
		slog.Error("rendering page", "page", body.Name(), "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	var out bytes.Buffer
	if err := layout.Execute(&out, struct {
		Service, Title string
		Wide           bool
		Body           template.HTML
	}{service, title, wide, template.HTML(content.String())}); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(out.Bytes())
}

var errorBody = template.Must(template.New("error").Parse(`<div class="error">
<span class="icon" aria-hidden="true">!</span>
<div><h1>{{.Title}}</h1><p>{{.Detail}}</p><p class="muted"><code>{{.Status}}</code></p></div>
</div>`))

// Error renders an error page.
func Error(w http.ResponseWriter, status int, service, title, detail string) {
	Render(w, status, service, title, errorBody, struct{ Title, Detail, Status string }{
		title, detail, fmt.Sprintf("%d %s", status, http.StatusText(status)),
	})
}
