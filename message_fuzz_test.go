//go:build go1.18
// +build go1.18

// Use of this source code is governed by the MIT license.

package ircmsg

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// These fuzz tests need Go 1.18 or later. Plain "go test" runs their seed
// inputs as regular tests; "go test -fuzz=FuzzName" searches for new failures.

// FuzzParseMessage checks that parsing never panics, that every message it
// accepts has a valid command, at most 15 params, no empty middle param and
// Tags that are either nil or not empty, and that Len and String agree.
func FuzzParseMessage(f *testing.F) {
	for _, s := range []string{
		"PING :x",
		"@a=b :n!u@h PRIVMSG #c :hi there",
		":nick  PRIVMSG #c :hi",
		"  @a  :n  X",
		`@k=a\sb;c PING srv`,
		"CMD a  b :c d",
		"CMD 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 :17",
		"@a=b ",
		"@a=b :nick",
		"@; PING x",
		"@=x X",
		":nick ",
		"   ",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		m := ParseMessage(raw)
		if m == nil {
			return
		}
		if m.Tags != nil && len(m.Tags) == 0 {
			t.Fatalf("empty non-nil Tags from %q", raw)
		}
		if !validCommand(m.Command) {
			t.Fatalf("bad command %q from %q", m.Command, raw)
		}
		if len(m.Params) > maxParams {
			t.Fatalf("%d params from %q", len(m.Params), raw)
		}
		for i := 0; i < len(m.Params)-1; i++ {
			if m.Params[i] == "" || strings.Contains(m.Params[i], " ") {
				t.Fatalf("bad middle param %d %q from %q", i, m.Params[i], raw)
			}
		}

		full, start := m.build()
		out := m.String()
		if m.Len() != len(full) || !strings.HasPrefix(string(full), out) {
			t.Fatalf("Len()=%d, String()=%q, full encoding %q", m.Len(), out, full)
		}
		// String only cuts the part after the tags, to at most maxLength
		// bytes and at most 3 fewer, so as not to split a character.
		if rest := len(out) - start; len(full)-start <= maxLength && len(out) != len(full) ||
			len(full)-start > maxLength && (rest > maxLength || rest <= maxLength-utf8.UTFMax) {
			t.Fatalf("cut to %d bytes after the tags from %d", rest, len(full)-start)
		}

		ParseMessage(out)
	})
}

// FuzzTagValue checks that any tag value survives encoding and decoding, apart
// from NUL, which is removed, and that the encoding never holds a character
// that would end the tag, the tags section or the line.
func FuzzTagValue(f *testing.F) {
	for _, s := range []string{"", "a; b\\", "\\s", "x\r\ny", "\\\\:", "=;=", "trailing\\", "a\x00b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		enc := Tags{"k": v}.String()
		if strings.ContainsAny(enc[1:], "; "+unsafeChars) {
			t.Fatalf("unsafe encoding of %q: %q", v, enc)
		}
		want := strings.ReplaceAll(v, "\x00", "")
		if got := ParseTags(enc[1:])["k"]; got != want {
			t.Fatalf("round trip %q -> %q -> %q", v, enc, got)
		}
	})
}

// FuzzParseTags checks that decoding never yields an empty key, and that the
// decoded tags survive encoding and decoding again, apart from NUL in values,
// which is removed.
func FuzzParseTags(f *testing.F) {
	for _, s := range []string{"a=1;;b=2;", "=1;a", `k=a\bc\`, `k=\:\s\r\n\\`, ";", "a=b=c", "0=\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		tags := ParseTags(raw)
		if _, ok := tags[""]; ok {
			t.Fatalf("empty key from %q", raw)
		}
		// Keys aren't escaped, so skip those that couldn't be written as they are.
		for k := range tags {
			if strings.ContainsAny(k, "=; "+unsafeChars) {
				return
			}
		}
		if len(tags) == 0 {
			return
		}
		want := Tags{}
		for k, v := range tags {
			want[k] = strings.ReplaceAll(v, "\x00", "")
		}
		if again := ParseTags(tags.String()[1:]); !reflect.DeepEqual(again, want) {
			t.Fatalf("round trip of %q: %#v -> %q -> %#v", raw, tags, tags.String(), again)
		}
	})
}

// FuzzTagKeys checks keys that removing CR, LF and NUL can make the same: each
// is written once, a key that needed no change keeps its own value, and the
// output doesn't depend on map order.
func FuzzTagKeys(f *testing.F) {
	f.Add("a", "a\r", "\ra")
	f.Add("a\r", "a\n", "b")
	f.Add("\r", "\x00", "")
	f.Fuzz(func(t *testing.T, k1, k2, k3 string) {
		// Keys aren't escaped, so these would break the output apart
		if strings.ContainsAny(k1+k2+k3, "=; ") {
			return
		}
		tags := Tags{k1: "1", k2: "2", k3: "3"}
		s := tags.String()
		for i := 0; i < 10; i++ {
			if again := tags.String(); again != s {
				t.Fatalf("%#v encoded as %q, then %q", tags, s, again)
			}
		}
		if strings.ContainsAny(s, unsafeChars) {
			t.Fatalf("%#v encoded as %q", tags, s)
		}
		got := Tags{}
		if s != "" {
			got = ParseTags(s[1:])
			if n := strings.Count(s, ";") + 1; len(got) != n {
				t.Fatalf("%#v encoded as %q: a key is repeated", tags, s)
			}
		}
		for k, v := range tags {
			c := strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(k)
			if c == "" {
				continue
			}
			if _, ok := got[c]; !ok {
				t.Fatalf("%#v encoded as %q: no key %q", tags, s, c)
			}
			if c == k && got[c] != v {
				t.Fatalf("%#v encoded as %q: %q = %q, want %q", tags, s, k, got[c], v)
			}
		}
	})
}

// FuzzValidate builds messages from arbitrary parts, with 0, 1 or 2 params
// (nparams mod 3). The output must never hold CR, LF or NUL, and a message that
// passes Validate must parse back to exactly what was sent.
func FuzzValidate(f *testing.F) {
	f.Add("time", "12:00", "nick", "user", "host", "PRIVMSG", "#chan", "hello there", uint8(2))
	f.Add("", "", "", "", "", "001", "me", ":)", uint8(2))
	f.Add("a", "x\r\ny", "srv", "", "", "ping", "x", "", uint8(2))
	f.Add("k", "\x00", "ni ck", "u", "h", "P1NG", ":x", "a\nb", uint8(2))
	f.Add("0", "0", "0", "@", "0", "A", "0", "0", uint8(2)) // '@' in the user once passed Validate
	f.Add("", "", "", "", "", "PING", "a b", "", uint8(1))
	f.Add("", "", "", "", "", "A", "", "", uint8(0))      // a one-letter command alone once couldn't be parsed
	f.Add("0", "", "", "0", "0", "0", "0", "0", uint8(2)) // no name, yet IsHostmask once said true
	f.Add("0", "0", "", "", ".", "0", "0", "0", uint8(1)) // no name: "@." reads back as a server name
	f.Fuzz(func(t *testing.T, tk, tv, name, user, host, cmd, p1, p2 string, nparams uint8) {
		m := &Message{Command: cmd}
		// No params is nil, as ParseMessage returns it
		if n := nparams % 3; n > 0 {
			m.Params = []string{p1, p2}[:n]
		}
		if tk != "" || tv != "" {
			m.Tags = Tags{tk: tv}
		}
		if name != "" || user != "" || host != "" {
			m.Prefix = &Prefix{Name: name, User: user, Host: host}
		}

		s := m.String()
		if strings.ContainsAny(s, unsafeChars) {
			t.Fatalf("unsafe output %q", s)
		}
		if p := m.Prefix; p != nil {
			// The message writes the prefix as Prefix.String does
			full, start := m.build()
			ps := p.String()
			if p.Len() != len(ps) || string(p.Bytes()) != ps || !strings.HasPrefix(string(full[start:]), ":"+ps+" ") {
				t.Fatalf("prefix %#v: String=%q Len=%d, message %q", p, ps, p.Len(), full)
			}
			// IsHostmask and IsServer agree with what is written, unless it
			// reads back as other parts: a '!' or '@' inside a part shifts
			// them, and with no name, a leading '!' or '@' joins the name
			if name, _, _ := p.parts(); name != "" && !strings.ContainsAny(p.Name+p.User+p.Host, "!@") {
				q := ParsePrefix(ps)
				if p.IsHostmask() != q.IsHostmask() || p.IsServer() != q.IsServer() {
					t.Fatalf("prefix %#v: IsHostmask=%v IsServer=%v, but %q gives %v %v",
						p, p.IsHostmask(), p.IsServer(), ps, q.IsHostmask(), q.IsServer())
				}
			}
		}
		if m.Len() < len(s) {
			t.Fatalf("Len()=%d is less than len(String())=%d", m.Len(), len(s))
		}
		b, encErr := m.Encode()
		if err := m.Validate(); fmt.Sprint(encErr) != fmt.Sprint(err) || err != nil && b != nil {
			t.Fatalf("Encode() = %q, %v; Validate() = %v", b, encErr, err)
		}
		if encErr != nil {
			return
		}
		if string(b) != s {
			t.Fatalf("Encode() = %q, String() = %q", b, s)
		}
		// The server limits only allow more
		if sb, err := m.EncodeServer(); err != nil || string(sb) != s {
			t.Fatalf("EncodeServer() = %q, %v for a message Encode accepts as %q", sb, err, s)
		}
		if m.Len() != len(s) {
			t.Fatalf("valid message was cut: Len()=%d, len(String())=%d", m.Len(), len(s))
		}

		p := ParseMessage(s)
		if p == nil {
			t.Fatalf("valid message %#v can't be parsed: %q", m, s)
		}
		if !reflect.DeepEqual(p.Tags, m.Tags) {
			t.Fatalf("tags %#v -> %q -> %#v", m.Tags, s, p.Tags)
		}
		if !reflect.DeepEqual(p.Prefix, m.Prefix) {
			t.Fatalf("prefix %#v -> %q -> %#v", m.Prefix, s, p.Prefix)
		}
		if p.Command != strings.ToUpper(m.Command) {
			t.Fatalf("command %q -> %q -> %q", m.Command, s, p.Command)
		}
		if !reflect.DeepEqual(p.Params, m.Params) {
			t.Fatalf("params %q -> %q -> %q", m.Params, s, p.Params)
		}
	})
}

// FuzzUpperASCII checks that upperASCII changes a-z to A-Z and keeps every
// other byte.
func FuzzUpperASCII(f *testing.F) {
	for _, s := range []string{"", "privmsg", "PING", "ınfo", "ſtats", "\xffcmd", "a\x00z{`@["} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := upperASCII(s)
		if len(out) != len(s) {
			t.Fatalf("%q -> %q changed length", s, out)
		}
		for i := 0; i < len(s); i++ {
			want := s[i]
			if 'a' <= want && want <= 'z' {
				want -= 'a' - 'A'
			}
			if out[i] != want {
				t.Fatalf("%q -> %q: byte %d is %q, want %q", s, out, i, out[i], want)
			}
		}
	})
}

// FuzzCut checks the length limit on a long last param: the output is at most
// maxLength bytes and at most 3 fewer, and valid UTF-8 stays valid.
func FuzzCut(f *testing.F) {
	f.Add("ā", 300)
	f.Add("😀", 200)
	f.Add("\xe9", 600)
	f.Add("aā😀", 100)
	f.Fuzz(func(t *testing.T, unit string, n int) {
		if unit == "" || n < 0 || n > 2000 || strings.ContainsAny(unit, " "+unsafeChars) {
			return
		}
		m := &Message{Command: "PRIVMSG", Params: []string{"#c", strings.Repeat(unit, n)}}
		full, s := m.Len(), m.String()
		if full <= maxLength {
			if len(s) != full {
				t.Fatalf("short message changed: %d -> %d bytes", full, len(s))
			}
			return
		}
		if len(s) > maxLength || len(s) <= maxLength-utf8.UTFMax {
			t.Fatalf("cut to %d bytes", len(s))
		}
		if utf8.ValidString(m.Params[1]) && !utf8.ValidString(s) {
			t.Fatalf("valid UTF-8 cut into invalid output, ending % x", s[len(s)-4:])
		}
	})
}
