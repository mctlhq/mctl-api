// Copyright 2025 MCTL Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package dburl hardens PostgreSQL connection strings for in-cluster CNPG.
package dburl

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// DefaultCNPGCAPath is where the Helm chart mounts the shared-pg CA when
// postgresCA.secretName is set. Used only if the file exists.
const DefaultCNPGCAPath = "/etc/cnpg/ca.crt"

// EnforceTLS upgrades a libpq/pgx connection string so the client requires
// TLS. sslmode=disable/allow/prefer (or a missing sslmode) becomes require,
// or verify-full when a CA file is available. Existing require/verify-*
// modes are left alone. Tests and local Postgres set ALLOW_INSECURE_DB=1.
//
// The string is read the way pgx (v5.11.0 and later) and libpq read it, so
// the decision is made on the settings pgx will use, and the result is written
// so that pgx cannot read it any other way: every other setting keeps its
// value and order, and the TLS settings come last, where pgx's
// last-occurrence-wins rule makes them the ones in effect. A string that
// cannot be read like that is an error, never passed on.
func EnforceTLS(connStr string) (string, error) {
	if connStr == "" || allowInsecureDB() {
		return connStr, nil
	}
	asURI := isURL(connStr)
	var out string
	var err error
	if asURI {
		out, err = enforceURL(connStr)
	} else {
		out, err = enforceKeyValue(connStr)
	}
	if err != nil {
		return "", err
	}
	// The TLS settings are where they win only in the form they were written
	// in. A keyword/value string whose first key starts like a URI, such as
	// "sslmode=disable postgres://u=x@db/", comes out starting with that key,
	// and pgx would read the result as a URI with the appended sslmode inside
	// its database name.
	if pgxReadsAsURI(out) != asURI {
		return "", errForm
	}
	return out, nil
}

// isURL reports whether connStr is a connection URI. pgx takes only a
// postgres:// or postgresql:// prefix as one and reads anything else as
// keyword/value, even when a value contains "://"; the scheme is matched
// case-insensitively here because net/url writes it back in lower case.
func isURL(connStr string) bool {
	scheme, _, ok := strings.Cut(connStr, "://")
	return ok && (strings.EqualFold(scheme, "postgres") || strings.EqualFold(scheme, "postgresql"))
}

// pgxReadsAsURI is the test pgx (pgconn.ParseConfigWithOptions) applies to
// pick its parser: these two prefixes exactly, nothing before them.
func pgxReadsAsURI(s string) bool {
	return strings.HasPrefix(s, "postgres://") || strings.HasPrefix(s, "postgresql://")
}

func allowInsecureDB() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ALLOW_INSECURE_DB"))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func caPath(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if v := strings.TrimSpace(os.Getenv("PGSSLROOTCERT")); v != "" {
		return v
	}
	if fileExists(DefaultCNPGCAPath) {
		return DefaultCNPGCAPath
	}
	return ""
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

var (
	errFragment   = errors.New("dburl: '#' in a connection URL")
	errQuery      = errors.New("dburl: invalid query parameter")
	errKeyValue   = errors.New("dburl: invalid keyword/value string")
	errNULInInput = errors.New("dburl: NUL byte in connection string")
	errForm       = errors.New("dburl: pgx would not read the result in the form it was written in")
)

// param is one setting of a connection string, decoded.
type param struct{ key, value string }

func enforceURL(connStr string) (string, error) {
	// pgx reads "#" as data, net/url as the start of a fragment that String
	// writes back after the query, so "?sslmode=require#&sslmode=disable" is
	// sslmode=disable to pgx. No rewrite keeps both readings.
	if strings.Contains(connStr, "#") {
		return "", errFragment
	}
	u, err := url.Parse(connStr)
	if err != nil {
		return "", fmt.Errorf("dburl: parse failed")
	}
	params, err := parseURLQuery(u.RawQuery)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for i, p := range enforceParams(params) {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(queryEscape(p.key))
		b.WriteByte('=')
		b.WriteString(queryEscape(p.value))
	}
	u.RawQuery = b.String()
	// net/url writes an empty authority without its "//" when the path is
	// empty too: postgres://?sslmode=verify-full would come out as
	// postgres:?sslmode=verify-full, which pgx reads as keyword/value with
	// one key named "postgres:?sslmode". An empty path "/" keeps the "//",
	// and pgx reads it as no path: no database, as before.
	if u.Host == "" && u.User == nil && u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}

// parseURLQuery reads a URI query the way libpq and pgx do: pairs separated by
// "&" only, exactly one "=" in each, both halves percent-decoded with "+" a
// literal plus. Whatever pgx would refuse is an error, so no pair is dropped.
func parseURLQuery(raw string) ([]param, error) {
	var params []param
	for raw != "" {
		pair := raw
		if i := strings.IndexByte(raw, '&'); i >= 0 {
			pair, raw = raw[:i], raw[i+1:]
		} else {
			raw = ""
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok || strings.Contains(v, "=") {
			return nil, errQuery
		}
		key, err := uriDecode(k)
		if err != nil {
			return nil, err
		}
		value, err := uriDecode(v)
		if err != nil {
			return nil, err
		}
		params = append(params, param{key, value})
	}
	return params, nil
}

// uriDecode percent-decodes one URI component like libpq: exactly two hex
// digits after "%", no %00, ASCII spaces around the component dropped and
// spaces inside it refused.
func uriDecode(raw string) (string, error) {
	raw = strings.Trim(raw, " ")
	if strings.Contains(raw, " ") {
		return "", errQuery
	}
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] != '%' {
			b.WriteByte(raw[i])
			continue
		}
		if i+2 >= len(raw) {
			return "", errQuery
		}
		c, err := strconv.ParseUint(raw[i+1:i+3], 16, 8)
		if err != nil || c == 0 {
			return "", errQuery
		}
		b.WriteByte(byte(c))
		i += 2
	}
	return b.String(), nil
}

// queryEscape percent-encodes s as a query component. url.QueryEscape writes
// a space as "+", which libpq and pgx read as a literal plus, and escapes
// every literal "+" as %2B, so each "+" it emits is a space.
func queryEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// enforceParams applies the TLS policy to params. pgx uses the last occurrence
// of a repeated key, so the last sslmode and sslrootcert decide. The other
// params keep their order, and the TLS settings follow them, once each.
//
// The URI-only alias ssl=true stays where it is: pgx applies it only when it
// comes after the last sslmode, which it no longer does, and it means
// sslmode=require, which this policy never weakens.
func enforceParams(params []param) []param {
	tls := url.Values{}
	out := make([]param, 0, len(params)+2)
	for _, p := range params {
		switch p.key {
		case "sslmode", "sslrootcert":
			tls.Set(p.key, p.value)
		default:
			out = append(out, p)
		}
	}
	applySSLMode(tls)
	out = append(out, param{"sslmode", tls.Get("sslmode")})
	if root, ok := tls["sslrootcert"]; ok {
		out = append(out, param{"sslrootcert", root[0]})
	}
	return out
}

func applySSLMode(q url.Values) {
	mode := strings.ToLower(q.Get("sslmode"))
	root := caPath(q.Get("sslrootcert"))
	switch mode {
	case "require", "verify-ca", "verify-full":
		if (mode == "verify-ca" || mode == "verify-full") && root != "" && q.Get("sslrootcert") == "" {
			q.Set("sslrootcert", root)
		}
	default:
		if root != "" {
			q.Set("sslmode", "verify-full")
			q.Set("sslrootcert", root)
		} else {
			q.Set("sslmode", "require")
		}
	}
}

func enforceKeyValue(connStr string) (string, error) {
	params, err := parseKeyValue(connStr)
	if err != nil {
		return "", err
	}
	params = enforceParams(params)
	out := make([]string, 0, len(params))
	for _, p := range params {
		out = append(out, p.key+"="+quoteKeyValue(p.value))
	}
	return strings.Join(out, " "), nil
}

const kvSpace = " \t\n\r\v\f"

// parseKeyValue reads a keyword/value string the way libpq and pgx (v5.11.0
// and later) do: whitespace may surround "=", a value is quoted with ' or runs
// to the next whitespace, and a backslash takes the next character literally.
// Splitting on whitespace instead would read "application_name=a\ sslmode=x"
// as setting sslmode, which pgx reads as part of application_name.
func parseKeyValue(s string) ([]param, error) {
	if strings.IndexByte(s, 0) >= 0 {
		return nil, errNULInInput
	}
	var params []param
	s = strings.TrimLeft(s, kvSpace)
	for s != "" {
		eq := strings.IndexByte(s, '=')
		if eq < 0 {
			return nil, errKeyValue
		}
		key := strings.Trim(s[:eq], kvSpace)
		if key == "" || strings.ContainsAny(key, kvSpace) {
			return nil, errKeyValue
		}
		s = strings.TrimLeft(s[eq+1:], kvSpace)
		var value strings.Builder
		if strings.HasPrefix(s, "'") {
			i := 1
			for ; i < len(s) && s[i] != '\''; i++ {
				if s[i] == '\\' {
					i++
					if i == len(s) {
						break
					}
				}
				value.WriteByte(s[i])
			}
			if i >= len(s) {
				return nil, errKeyValue
			}
			s = s[i+1:]
		} else {
			i := 0
			for ; i < len(s) && !strings.ContainsRune(kvSpace, rune(s[i])); i++ {
				if s[i] == '\\' {
					i++
					if i == len(s) {
						break
					}
				}
				value.WriteByte(s[i])
			}
			s = s[i:]
		}
		params = append(params, param{key, value.String()})
		s = strings.TrimLeft(s, kvSpace)
	}
	return params, nil
}

// quoteKeyValue writes v so that libpq and pgx read it back as v. A value is
// quoted when it is empty, which unquoted would take the next setting as its
// value, or holds whitespace, a quote or a backslash.
func quoteKeyValue(v string) string {
	if v != "" && !strings.ContainsAny(v, kvSpace+"'\\") {
		return v
	}
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
}
