package api

import (
	"html/template"
	"net/http"
	"slices"
	"strings"
	"time"
)

// pageShell is the one frame for every HTML page mctl-api renders itself
// (mctl-api#654): the OAuth chooser and refusals and the identity-link
// pages. It carries the MCTL logo and the palette of the ZITADEL label
// policy (mctl-gitops zitadel-iac/iac/branding.tf), so a sign-in that
// passes through auth.mctl.ai keeps one look.
//
// Everything is inline: the pages are served with default-src 'none' and
// style-src 'unsafe-inline' only. The logo is inline SVG markup, which is
// part of the document, not a fetched image, so it needs no img-src. It is
// zitadel-iac/iac/branding-sidebar-{light,dark}.svg with the two baked
// colors replaced by the palette variables.
//
// A page adds only its "actions" template; title and lines are drawn here.
var pageShell = template.Must(template.New("shell").Parse(`{{define "page"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{{.Title}} · MCTL</title>
<style>
:root{--primary:#b83d28;--bg:#f1ede4;--font:#15181d;--warn:#c23b3b;--card:#fff;--muted:#5c6068;--line:rgba(21,24,29,.12);--on-primary:#fff}
@media (prefers-color-scheme:dark){:root{--primary:#e25a3c;--bg:#0a0b0d;--font:#e6e7e9;--warn:#ff6b6b;--card:#15171b;--muted:#9a9ea6;--line:rgba(230,231,233,.14);--on-primary:#0a0b0d}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1rem;background:var(--bg);color:var(--font);font:1rem/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.card{width:100%;max-width:27rem;background:var(--card);border:1px solid var(--line);border-radius:.75rem;padding:2rem 1.75rem}
.card.wide{max-width:44rem}
.card.warn{border-top:.25rem solid var(--warn)}
.logo{display:block;width:110px;height:32px}
.logo path{stroke:var(--primary)}.logo circle{fill:var(--primary)}.logo text{fill:var(--font)}
h1{font-size:1.375rem;line-height:1.3;margin:1.5rem 0 .75rem}
p{margin:0 0 .75rem;overflow-wrap:anywhere}
.block h2{font-size:1rem;margin:1.25rem 0 .5rem;overflow-wrap:anywhere}
.block pre{margin:0;padding:.75rem;border:1px solid var(--line);border-radius:.5rem;white-space:pre-wrap;overflow-wrap:anywhere;font:.875rem/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}
.block mark{border:1px solid var(--warn);border-radius:.25rem;padding:0 .125rem;background:transparent;color:var(--warn)}
.actions{display:flex;flex-direction:column;gap:.625rem;margin:1.5rem 0 0}
.actions a,.actions button{display:block;width:100%;padding:.75rem 1rem;border:1px solid var(--primary);border-radius:.5rem;background:var(--primary);color:var(--on-primary);font:inherit;font-weight:600;text-align:center;text-decoration:none;cursor:pointer}
.actions a.secondary,.actions button.secondary{background:transparent;color:var(--primary)}
.actions button.minor{align-self:center;width:auto;padding:.25rem .5rem;border-color:transparent;background:transparent;color:var(--muted);font-size:.875rem;font-weight:400;text-decoration:underline}
.actions a:focus-visible,.actions button:focus-visible{outline:2px solid var(--primary);outline-offset:2px}
.actions button:disabled{opacity:.6;cursor:not-allowed}
.legacy{margin:1.25rem 0 0;text-align:center;font-size:.875rem}.legacy a{color:var(--muted)}
@media (max-width:30rem){body{align-items:flex-start;padding:1rem 1rem 2rem}.card{padding:1.5rem 1.25rem}}
</style></head>
<body><main class="card{{if .Wide}} wide{{end}}{{if .Warn}} warn{{end}}" data-shell="mctl">
<svg class="logo" role="img" aria-label="MCTL" xmlns="http://www.w3.org/2000/svg" width="110" height="32" viewBox="0 0 110 32" fill="none"><g transform="scale(0.0625)"><path d="M256 60L435.263 158V354L256 452L76.7372 354V158L256 60Z" stroke-width="48" stroke-linejoin="round"/><circle cx="256" cy="256" r="64"/></g><text x="40" y="22" font-family="system-ui, -apple-system, sans-serif" font-size="18" font-weight="700" letter-spacing="1.5">MCTL</text></svg>
<h1>{{.Title}}</h1>{{range .Rows}}<p>{{.Before}}{{if .URL}}<a href="{{.URL}}" target="_blank" rel="noopener noreferrer">{{.Text}}</a>{{end}}{{if .Apart}}<bdi>{{range .Apart}}{{if .Marker}}<mark>{{.Text}}</mark>{{else}}{{.Text}}{{end}}{{end}}</bdi>{{end}}{{if .DateTime}}<time datetime="{{.DateTime}}">{{.Date}}</time>{{end}}{{.After}}</p>{{end}}
{{template "actions" .Page}}
</main></body></html>{{end}}`))

// shellPage is a page drawn in pageShell; actions is its "actions"
// template, executed with the page's own data.
func shellPage(name, actions string, partials ...string) *template.Template {
	return template.Must(template.Must(pageShell.Clone()).New(name).Parse(`{{define "actions"}}` + actions + `{{end}}` + strings.Join(partials, "")))
}

type shellData struct {
	Title string
	Lines []string
	// Links turns a part of a line into a link: the first line that
	// contains a link's Text shows that part as an anchor to URL. A page
	// builds URLs itself, https only; html/template still filters the href.
	Links []shellLink
	// Apart is drawn isolated in direction from the rest of its line, with
	// markers for the characters a page would hide, reorder or alter.
	Apart collabApart
	// Expiry, if set, is the time whose pageDate text in the lines is marked
	// up with its RFC 3339 value.
	Expiry time.Time
	// Wide gives a page that shows long hashes and a diff a wider card.
	Wide bool
	// Warn marks a refusal or failure, any status from 400 up.
	Warn bool
	Page any
}

// renderShellPage writes page with the headers every shell page shares;
// csp differs only where a page posts a form.
func renderShellPage(w http.ResponseWriter, status int, csp string, page *template.Template, d shellData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", csp)
	w.WriteHeader(status)
	d.Warn = status >= http.StatusBadRequest
	_ = page.ExecuteTemplate(w, "page", d)
}

// shellLink is a part of a line shown as a link.
type shellLink struct{ Text, URL string }

// collabApart names stored free text inside a line: Text where it follows
// Before at the start of a line.
type collabApart struct{ Before, Text string }

// Marked reports whether Text is drawn with at least one marker.
func (a collabApart) Marked() bool {
	return slices.ContainsFunc(collabSegments(a.Text), func(s collabSegment) bool { return s.Marker })
}

// shellRow is one line split around its link or its isolated text, if it has
// either.
type shellRow struct {
	Before, Text, URL string
	Apart             []collabSegment
	Date, DateTime    string
	After             string
}

// Rows is Lines with each link applied to the first line holding its text.
func (d shellData) Rows() []shellRow {
	rows := make([]shellRow, len(d.Lines))
	used := make([]bool, len(d.Links))
	for i, line := range d.Lines {
		rows[i] = shellRow{Before: line}
		for j, l := range d.Links {
			if used[j] || l.Text == "" || l.URL == "" {
				continue
			}
			if before, after, ok := strings.Cut(line, l.Text); ok {
				rows[i] = shellRow{Before: before, Text: l.Text, URL: l.URL, After: after}
				used[j] = true
				break
			}
		}
	}
	if a := d.Apart; a.Text != "" {
		for i := range rows {
			if after, ok := strings.CutPrefix(rows[i].Before, a.Before+a.Text); ok && rows[i].URL == "" {
				rows[i] = shellRow{Before: a.Before, Apart: collabSegments(a.Text), After: after}
				break
			}
		}
	}
	if !d.Expiry.IsZero() {
		date := pageDate(d.Expiry)
		// From the end: the expiry line comes after the requester's, whose
		// text could hold the same date.
		for i := len(rows) - 1; i >= 0; i-- {
			if rows[i].URL != "" || rows[i].Apart != nil {
				continue
			}
			if before, after, ok := strings.Cut(rows[i].Before, date); ok {
				rows[i] = shellRow{Before: before, Date: date, DateTime: d.Expiry.UTC().Format(time.RFC3339), After: after}
				break
			}
		}
	}
	return rows
}
