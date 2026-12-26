package middleware

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"regexp"
)

// ScriptHash is the Content-Security-Policy source that allows one inline
// script by its exact text, quotes included: 'sha256-…'. An event handler
// attribute is matched the same way, but only when the policy also has
// 'unsafe-hashes'.
func ScriptHash(src []byte) string {
	// The HTML parser turns CRLF and CR into LF before a browser hashes the text.
	src = bytes.ReplaceAll(src, []byte("\r\n"), []byte("\n"))
	src = bytes.ReplaceAll(src, []byte("\r"), []byte("\n"))
	sum := sha256.Sum256(src)
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

var (
	scriptElement = regexp.MustCompile(`(?is)<script((?:\s(?:[^>"']|"[^"]*"|'[^']*')*)?)>(.*?)</script[\s/>]`)
	scriptSrc     = regexp.MustCompile(`(?i)\ssrc\s*=`)
	// A data block (JSON-LD, JSON) never runs, so it needs no permission.
	scriptData = regexp.MustCompile(`(?i)\stype\s*=\s*["']?application/(?:[a-z.]+\+)?json\b`)
)

// InlineScriptHashes is the ScriptHash of every inline script in a page, in
// order and without repeats, for a script-src that allows those and no others.
//
// Only pass a page the site built itself, before any request data is in it:
// a hash is permission to run, so a script someone injected into the page
// would be given it too.
func InlineScriptHashes(page []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range scriptElement.FindAllSubmatch(page, -1) {
		if scriptSrc.Match(m[1]) || scriptData.Match(m[1]) {
			continue
		}
		h := ScriptHash(m[2])
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}
