package capture

import "strings"

// Cookie is one parsed cookie from a request Cookie header or a response
// Set-Cookie header. Attributes are kept as strings so an inspector can show
// them verbatim even for values the standard library would reject.
type Cookie struct {
	Name     string
	Value    string
	Domain   string
	Path     string
	Expires  string
	MaxAge   string
	SameSite string
	Secure   bool
	HttpOnly bool
	Source   string // "request" | "response"
}

// ParseCookieHeader parses a `Cookie: a=1; b=2` value.
func ParseCookieHeader(value string) []Cookie {
	var out []Cookie
	for _, part := range strings.Split(value, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, val, _ := strings.Cut(part, "=")
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		out = append(out, Cookie{Name: name, Value: strings.TrimSpace(val), Source: "request"})
	}
	return out
}

// ParseSetCookie parses one `Set-Cookie` value, including its attributes.
func ParseSetCookie(value string) Cookie {
	parts := strings.Split(value, ";")
	c := Cookie{Source: "response"}
	if len(parts) == 0 {
		return c
	}
	name, val, _ := strings.Cut(strings.TrimSpace(parts[0]), "=")
	c.Name, c.Value = strings.TrimSpace(name), strings.TrimSpace(val)
	for _, attr := range parts[1:] {
		key, v, _ := strings.Cut(strings.TrimSpace(attr), "=")
		key = strings.ToLower(strings.TrimSpace(key))
		v = strings.TrimSpace(v)
		switch key {
		case "domain":
			c.Domain = v
		case "path":
			c.Path = v
		case "expires":
			c.Expires = v
		case "max-age":
			c.MaxAge = v
		case "samesite":
			c.SameSite = v
		case "secure":
			c.Secure = true
		case "httponly":
			c.HttpOnly = true
		}
	}
	return c
}

// RequestCookies returns every cookie the client sent.
func (r *Record) RequestCookies() []Cookie {
	var out []Cookie
	for _, h := range r.ReqHeaders {
		if strings.EqualFold(strings.TrimSpace(h.Key), "Cookie") {
			out = append(out, ParseCookieHeader(h.Value)...)
		}
	}
	return out
}

// ResponseCookies returns every Set-Cookie the origin sent.
func (r *Record) ResponseCookies() []Cookie {
	var out []Cookie
	for _, h := range r.RespHeaders {
		if strings.EqualFold(strings.TrimSpace(h.Key), "Set-Cookie") {
			out = append(out, ParseSetCookie(h.Value))
		}
	}
	return out
}
