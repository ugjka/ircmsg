// Copyright 2014 Vic Demuzere
//
// Use of this source code is governed by the MIT license.

package ircmsg

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// Various constants used for formatting IRC messages.
const (
	tags          byte = 0x40 // Tag start indicator
	tagsEquals    byte = 0x3D // Keys and values are separated using equal signs
	tagsSeparator byte = 0x3B // Separator between multiple tags
	prefix        byte = 0x3A // Prefix or last argument
	prefixUser    byte = 0x21 // Username
	prefixHost    byte = 0x40 // Hostname
	space         byte = 0x20 // Separator

	maxLength  = 510  // Maximum length without tags is 512 - 2 for the line endings.
	maxTagData = 4094 // Maximum tag data a client may send, without '@' and the trailing space (IRCv3).
	maxTags    = 8191 // Maximum size of the tags section a server may send, '@' and the trailing space included (IRCv3).
	maxParams  = 15   // RFC 2812: anything after the 14th middle param is read as the last one.

	// Characters that can't appear anywhere in a message: CR and LF end the
	// line, so they would let a value inject another command, and NUL isn't
	// allowed at all.
	unsafeChars = "\r\n\x00"
)

var (
	// Tag values must escape these characters, which would otherwise end the
	// tag, the tags section or the line. A backslash escapes itself.
	// unescapeTagValue reverses this.
	tagEscaper = strings.NewReplacer("\\", "\\\\", ";", "\\:", " ", "\\s", "\r", "\\r", "\n", "\\n")

	// unsafeStripper removes unsafeChars. It works on bytes, so text that isn't
	// valid UTF-8 passes through unchanged.
	unsafeStripper = strings.NewReplacer("\r", "", "\n", "", "\x00", "")
)

func cutsetFunc(r rune) bool {
	// Characters to trim from prefixes/messages.
	return r == '\r' || r == '\n'
}

// Tags represents (optional) tags added to the start of each message.
// See IRCv3 Message Tags (https://ircv3.net/specs/extensions/message-tags).
//
//	<message>       ::= ['@' <tags> <SPACE>] [':' <prefix> <SPACE> ] <command> <params> <crlf>
//	<tags>          ::= <tag> [';' <tag>]*
//	<tag>           ::= <key> ['=' <escaped value>]
//	<key>           ::= [ <client_prefix> ] [ <vendor> '/' ] <key_name>
//	<client_prefix> ::= '+'
//	<key_name>      ::= <non-empty sequence of letters, digits, hyphens (`-`)>
//	<escaped value> ::= <sequence of zero or more utf8 characters except NUL, CR, LF, semicolon (`;`) and SPACE>
//	<vendor>        ::= <host>
type Tags map[string]string

// ParseTags takes a string and attempts to create a Tags struct
func ParseTags(raw string) (t Tags) {
	t = make(Tags)

	tags := strings.Split(raw, string(tagsSeparator))

	for _, val := range tags {
		tagParts := strings.SplitN(val, string(tagsEquals), 2)
		// Tag must at least contain a key
		if tagParts[0] == "" {
			continue
		}

		// Tag only contains key, set empty value
		if len(tagParts) == 1 {
			t[tagParts[0]] = ""
			continue
		}

		// Only the value is escaped, never the key
		t[tagParts[0]] = unescapeTagValue(tagParts[1])
	}

	return t
}

// unescapeTagValue decodes an escaped tag value. As the IRCv3 spec requires, a
// backslash before any other character is dropped, and so is a lone backslash
// at the end.
func unescapeTagValue(v string) string {
	if strings.IndexByte(v, '\\') < 0 {
		return v
	}

	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); i++ {
		if v[i] != '\\' {
			b.WriteByte(v[i])
			continue
		}
		i++
		if i == len(v) {
			break
		}
		switch v[i] {
		case ':':
			b.WriteByte(';')
		case 's':
			b.WriteByte(' ')
		case 'r':
			b.WriteByte('\r')
		case 'n':
			b.WriteByte('\n')
		default:
			b.WriteByte(v[i]) // "\\" and unknown escapes
		}
	}
	return b.String()
}

// GetTag checks whether a tag with the given key exists. The boolean return value indicates whether a value was found
func (t Tags) GetTag(key string) (string, bool) {
	if t != nil {
		if val, ok := t[key]; ok {
			return val, true
		}
	}

	return "", false
}

// writable reports whether t holds any tag that writeTo would write.
func (t Tags) writable() bool {
	for k := range t {
		if unsafeStripper.Replace(k) != "" {
			return true
		}
	}
	return false
}

// writeTo is an utility function to write the tags list to a bytes.Buffer.
// CR, LF and NUL are removed from keys, and NUL from values, where CR and LF
// are escaped. Tags whose key is then empty are skipped, since they can't be
// parsed back. So is a key that becomes the same as another: a key that
// needed no change wins, or else the first in sorted order. Tags are written
// sorted by key, so the output is always the same.
func (t Tags) writeTo(buffer *bytes.Buffer) {
	buffer.WriteByte(tags)

	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var stripped map[string]bool // keys written after removing characters
	first := true
	for _, k := range keys {
		v := t[k]
		if k == "" {
			continue
		}
		if c := unsafeStripper.Replace(k); c != k {
			if _, clean := t[c]; c == "" || clean || stripped[c] {
				continue
			}
			if stripped == nil {
				stripped = make(map[string]bool)
			}
			stripped[c] = true
			k = c
		}
		if !first {
			buffer.WriteByte(tagsSeparator)
		}
		first = false

		buffer.WriteString(k)
		if v != "" {
			buffer.WriteByte(tagsEquals)
			buffer.WriteString(unsafeStripper.Replace(tagEscaper.Replace(v)))
		}
	}
}

// Bytes returns the []byte representation of this collection of message tags,
// or nil if there are no tags to write: a lone '@' isn't a valid tags section.
func (t Tags) Bytes() []byte {
	if !t.writable() {
		return nil
	}

	buffer := new(bytes.Buffer)
	t.writeTo(buffer)
	return buffer.Bytes()
}

// String returns the string representation of all set message tags
func (t Tags) String() (s string) {
	return string(t.Bytes())
}

// Prefix represents the prefix (sender) of an IRC message.
// See RFC1459 section 2.3.1.
//
//	<servername> | <nick> [ '!' <user> ] [ '@' <host> ]
type Prefix struct {
	Name string // Nick- or servername
	User string // Username
	Host string // Hostname
}

func indexByte(s string, c byte) int {
	return strings.IndexByte(s, c)
}

// ParsePrefix takes a string and attempts to create a Prefix struct.
func ParsePrefix(raw string) (p *Prefix) {

	p = new(Prefix)

	user := indexByte(raw, prefixUser)
	host := indexByte(raw, prefixHost)

	switch {

	case user > 0 && host > user:
		p.Name = raw[:user]
		p.User = raw[user+1 : host]
		p.Host = raw[host+1:]

	case user > 0:
		p.Name = raw[:user]
		p.User = raw[user+1:]

	case host > 0:
		p.Name = raw[:host]
		p.Host = raw[host+1:]

	default:
		p.Name = raw

	}

	return p
}

// parts returns the parts of p with CR, LF and NUL removed, as they are
// written. A part that is then empty is left out, with its '!' or '@'.
func (p *Prefix) parts() (name, user, host string) {
	return stripUnsafe(p.Name), stripUnsafe(p.User), stripUnsafe(p.Host)
}

// stripUnsafe removes unsafeChars from s. Most strings have none, and looking
// for them first is cheaper than calling unsafeStripper.
func stripUnsafe(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == '\r' || c == '\n' || c == 0 {
			return unsafeStripper.Replace(s)
		}
	}
	return s
}

// Len calculates the length of the string representation of this prefix.
// It returns 0 for a nil prefix.
func (p *Prefix) Len() (length int) {
	if p == nil {
		return 0
	}
	name, user, host := p.parts()
	length = len(name)
	if len(user) > 0 {
		length = length + len(user) + 1
	}
	if len(host) > 0 {
		length = length + len(host) + 1
	}
	return
}

// Bytes returns a []byte representation of this prefix, as String, or nil for
// a nil prefix.
func (p *Prefix) Bytes() []byte {
	if p == nil {
		return nil
	}
	return []byte(p.String())
}

// String returns a string representation of this prefix, or "" for a nil
// prefix. CR, LF and NUL are removed, as Message.String does.
func (p *Prefix) String() (s string) {
	if p == nil {
		return ""
	}
	// Benchmarks revealed that in this case simple string concatenation
	// is actually faster than using a ByteBuffer as in (*Message).String().
	// One concatenation per case means one allocation.
	name, user, host := p.parts()
	switch {
	case user != "" && host != "":
		return name + string(prefixUser) + user + string(prefixHost) + host
	case user != "":
		return name + string(prefixUser) + user
	case host != "":
		return name + string(prefixHost) + host
	}
	return name
}

// IsHostmask returns true if this prefix looks like a user hostmask: it has a
// name, a user and a host. Like IsServer, it looks at the prefix as String
// writes it, with CR, LF and NUL removed.
// It returns false for a nil prefix.
func (p *Prefix) IsHostmask() bool {
	if p == nil {
		return false
	}
	name, user, host := p.parts()
	return name != "" && user != "" && host != ""
}

// IsServer returns true if this prefix looks like a server name: it has no
// user or host, and its name has a dot. Nicknames can't contain dots (RFC 2812
// section 2.3.1), so a bare nick isn't taken for a server. A server name
// without a dot, such as "localhost", is read as a nick. Like IsHostmask, it
// looks at the prefix as String writes it, with CR, LF and NUL removed.
// It returns false for a nil prefix.
func (p *Prefix) IsServer() bool {
	if p == nil {
		return false
	}
	name, user, host := p.parts()
	return user == "" && host == "" && strings.Contains(name, ".")
}

// writeTo is an utility function to write the prefix to the bytes.Buffer in Message.String().
// It writes the same as String.
func (p *Prefix) writeTo(buffer *bytes.Buffer) {
	name, user, host := p.parts()
	buffer.WriteString(name)
	if len(user) > 0 {
		buffer.WriteByte(prefixUser)
		buffer.WriteString(user)
	}
	if len(host) > 0 {
		buffer.WriteByte(prefixHost)
		buffer.WriteString(host)
	}
}

// Message represents an IRC protocol message.
// See RFC1459 section 2.3.1.
//
//	<message>  ::= [':' <prefix> <SPACE> ] <command> <params> <crlf>
//	<prefix>   ::= <servername> | <nick> [ '!' <user> ] [ '@' <host> ]
//	<command>  ::= <letter> { <letter> } | <number> <number> <number>
//	<SPACE>    ::= ' ' { ' ' }
//	<params>   ::= <SPACE> [ ':' <trailing> | <middle> <params> ]
//
//	<middle>   ::= <Any *non-empty* sequence of octets not including SPACE
//	               or NUL or CR or LF, the first of which may not be ':'>
//	<trailing> ::= <Any, possibly *empty*, sequence of octets not including
//	               NUL or CR or LF>
//
//	<crlf>     ::= CR LF
type Message struct {
	Tags
	// Prefix is nil if the message has none. Its methods, promoted to
	// Message, handle that, but its fields don't: check m.Prefix != nil
	// before reading m.Name, m.User or m.Host.
	*Prefix
	Command string
	Params  []string
}

// Param returns the i'th parameter.
// Returns the empty string if the requested parameter does not exist.
func (m *Message) Param(i int) string {
	if i < 0 || i >= len(m.Params) {
		return ""
	}
	return m.Params[i]
}

// Trailing returns the last parameter.
// Returns the empty string if there are no parameters.
func (m *Message) Trailing() string {
	if len(m.Params) > 0 {
		return m.Params[len(m.Params)-1]
	}
	return ""
}

// skipSpaces returns the index of the first non-space byte in s at or after i.
func skipSpaces(s string, i int) int {
	for i < len(s) && s[i] == space {
		i++
	}
	return i
}

// parseParams splits s, the rest of the line after the command, into
// parameters. RFC 1459 treats a run of spaces as one separator, so spaces
// before a parameter are skipped, and so are any at the end that aren't part
// of the last one. A parameter starting with ':' is the last one and runs to
// the end of the line. So does the one after the 14th, with or without a ':',
// as RFC 2812 says. It returns nil if there are no parameters.
func parseParams(s string) (params []string) {
	for {
		s = s[skipSpaces(s, 0):]
		switch {
		case s == "":
			return params
		case s[0] == prefix:
			return append(params, s[1:])
		case len(params) == maxParams-1:
			return append(params, s)
		}
		i := strings.IndexByte(s, space)
		if i < 0 {
			return append(params, s)
		}
		params = append(params, s[:i])
		s = s[i:]
	}
}

// upperASCII returns s with the ASCII letters a-z in upper case and every other
// byte unchanged. strings.ToUpper follows Unicode rules instead, which can turn
// an invalid command into a real one ("ınfo" into "INFO") and replaces bytes
// that aren't valid UTF-8. ParseMessage checks the command first, so that can't
// happen there, but this is also cheaper.
func upperASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if 'a' <= s[i] && s[i] <= 'z' {
			b := []byte(s)
			for ; i < len(b); i++ {
				if 'a' <= b[i] && b[i] <= 'z' {
					b[i] -= 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// ParseMessage takes a string and attempts to create a Message struct.
// Returns nil if the Message is invalid. Tags with an empty key don't make it
// invalid: they are skipped, and Tags is nil if none are left.
//
// The command must be ASCII letters or three digits, as RFC 1459 defines it,
// and is returned in upper case.
//
// There are at most 15 parameters. As RFC 2812 says, everything after the
// 14th is the last one, spaces included, with or without a ':' before it.
func ParseMessage(raw string) (m *Message) {

	// Ignore empty messages, and any spaces before the message. One byte can
	// still be a message: a one-letter command.
	raw = strings.TrimLeft(strings.TrimFunc(raw, cutsetFunc), string(space))
	if raw == "" {
		return nil
	}

	i, j, k := 0, 0, 0

	m = new(Message)

	if raw[k] == tags {
		// Tags end with a space
		k = indexByte(raw, space)
		if k < 0 {
			return nil
		}

		// IRCv3 forbids rejecting a message for an invalid tag key, so tags
		// with an empty key are skipped, even if none are left, as in "@;".
		m.Tags = ParseTags(raw[1:k])
		if len(m.Tags) == 0 {
			m.Tags = nil
		}

		// Skip the spaces at the end of the tags
		k = skipSpaces(raw, k)

		// The message must not end after the tags
		if k >= len(raw) {
			return nil
		}
	}

	if raw[k] == prefix {
		// Prefix ends with a space.
		i = k + indexByte(raw[k:], space)

		// Prefix string must not be empty if the indicator is present.
		// This also rejects a prefix with no space after it: indexByte
		// then returns -1, which puts i before k.
		if i < k+2 {
			return nil
		}

		m.Prefix = ParsePrefix(raw[k+1 : i])

		// Skip the spaces at the end of the prefix
		i = skipSpaces(raw, i)
	} else {
		i = k
	}

	// The command must not be empty
	if i >= len(raw) {
		return nil
	}

	// Find end of command
	j = i + indexByte(raw[i:], space)
	if j < i {
		// No space, so no parameters
		j = len(raw)
	}

	// The command must be letters, or a three-digit numeric
	if !validCommand(raw[i:j]) {
		return nil
	}
	m.Command = upperASCII(raw[i:j])

	m.Params = parseParams(raw[j:])

	return m
}

// Len calculates the length of the string representation of this message,
// tags included. It does not apply the length limit that Bytes and String
// enforce, so it can be larger than len(m.String()).
func (m *Message) Len() int {
	out, _ := m.build()
	return len(out)
}

// Bytes returns a []byte representation of this message.
//
// As noted in rfc2812 section 2.3, messages should not exceed 512 characters
// in length. This method forces that limit by discarding any characters
// exceeding the length limit. Message tags don't count toward it: IRCv3 gives
// them a separate limit of 8191 bytes, which this method does not enforce.
//
// CR, LF and NUL are removed, since they would end the line early or aren't
// allowed (in tag values, CR and LF are escaped instead). A tag whose key is
// then empty, or the same as another key, is skipped. Other invalid values,
// such as a middle parameter containing a space, are written as they are. To
// send a message, use Encode, which returns an error for those instead.
func (m *Message) Bytes() []byte {
	out, start := m.build()

	// We need the limit the buffer length.
	if len(out)-start > maxLength {
		out = out[:cutPoint(out, start+maxLength)]
	}

	return out
}

// cutPoint returns cut, moved back to the start of a UTF-8 character if
// cutting b there would split one. Bytes that aren't valid UTF-8 are cut
// where they fall, so other encodings lose nothing extra.
func cutPoint(b []byte, cut int) int {
	for i := cut - 1; i >= 0 && i > cut-utf8.UTFMax; i-- {
		if utf8.RuneStart(b[i]) {
			r, size := utf8.DecodeRune(b[i:])
			if (r != utf8.RuneError || size > 1) && i+size > cut {
				return i
			}
			break
		}
	}
	return cut
}

// String returns a string representation of this message, encoded as by Bytes.
// It never fails, which suits logging and printing; to send a message, use
// Encode.
func (m *Message) String() string {
	return string(m.Bytes())
}

// Encode returns the message as it is sent, without the line ending, or the
// error that Validate returns for it. Unlike Bytes and String, it never
// changes or cuts the message, so ParseMessage reads the line back as it was,
// with the command in upper case.
//
// Encode is for a client. A server, which may send more tag data, should use
// EncodeServer.
func (m *Message) Encode() ([]byte, error) {
	return m.validate(false)
}

// EncodeServer is Encode for a server: it returns the error that
// ValidateServer returns, and otherwise the same as Encode.
func (m *Message) EncodeServer() ([]byte, error) {
	return m.validate(true)
}

// build writes the message without applying the length limit. It returns the
// bytes and the index where the part after the tags begins.
func (m *Message) build() ([]byte, int) {
	buffer := new(bytes.Buffer)

	// Message tags (writeTo adds the leading '@'), unless there are none to
	// write: a lone '@' can't be parsed
	if m.Tags.writable() {
		m.Tags.writeTo(buffer)
		buffer.WriteByte(space)
	}

	// The length limit applies to everything after the tags
	start := buffer.Len()

	// Message prefix
	if m.Prefix != nil {
		buffer.WriteByte(prefix)
		m.Prefix.writeTo(buffer)
		buffer.WriteByte(space)
	}

	// Command is required
	buffer.WriteString(unsafeStripper.Replace(m.Command))

	// Space separated list of arguments
	if len(m.Params) > 1 {
		for _, param := range m.Params[:len(m.Params)-1] {
			buffer.WriteByte(space)
			buffer.WriteString(unsafeStripper.Replace(param))
		}
	}

	if len(m.Params) > 0 {
		buffer.WriteByte(space)
		// Strip first: removing characters can change whether a colon is needed
		trailing := unsafeStripper.Replace(m.Trailing())
		if len(trailing) < 1 || strings.Contains(trailing, " ") || trailing[0] == ':' {
			buffer.WriteByte(prefix)
		}
		buffer.WriteString(trailing)
	}

	return buffer.Bytes(), start
}

// Validate checks that m can be sent as it is. Encode makes the same checks.
// Bytes and String never fail: they remove CR, LF and NUL, skip tags whose key
// is then empty or repeated, cut the message at the length limit, and write
// other invalid values as they are. So a message that fails Validate may arrive
// changed or be misread.
//
// The prefix must be split into its parts, as ParsePrefix does: a Name that
// holds a whole "nick!user@host" is rejected.
//
// Tag keys must follow the IRCv3 grammar: an optional '+' for client-only
// tags, an optional vendor that is a DNS name, such as "example.com/" or
// "draft/", then a name of ASCII letters, digits, hyphens and dots. Tag values must be valid UTF-8 and
// must not hold NUL.
//
// Tags are checked against the IRCv3 limit for messages a client sends: 4094
// bytes, not counting the '@' and the space after the tags. A server adding
// its own tags may send more, which Validate would reject: a server should use
// ValidateServer.
func (m *Message) Validate() error {
	_, err := m.validate(false)
	return err
}

// ValidateServer is Validate for a server. It checks everything Validate does,
// except that the tags may take up the IRCv3 limit for a server: 8191 bytes,
// the '@' and the space after the tags included. That leaves room for the
// server's own tags on a message from a client.
func (m *Message) ValidateServer() error {
	_, err := m.validate(true)
	return err
}

// validate does the checks for Validate, or for ValidateServer if server is
// true, and if they pass, returns the message as Encode does, so Encode
// doesn't build it twice.
func (m *Message) validate(server bool) ([]byte, error) {
	for k, v := range m.Tags {
		if !validTagKey(k) {
			return nil, fmt.Errorf("ircmsg: invalid tag key %q", k)
		}
		if strings.IndexByte(v, 0) >= 0 {
			return nil, fmt.Errorf("ircmsg: NUL in the value of tag %q", k)
		}
		if !utf8.ValidString(v) {
			return nil, fmt.Errorf("ircmsg: value of tag %q isn't valid UTF-8", k)
		}
	}

	if p := m.Prefix; p != nil {
		// '!' and '@' separate the parts, so inside one they shift the rest
		if p.Name == "" || strings.ContainsAny(p.Name+p.User+p.Host, " !@"+unsafeChars) {
			return nil, fmt.Errorf("ircmsg: invalid prefix: name %q, user %q, host %q", p.Name, p.User, p.Host)
		}
	}

	if !validCommand(m.Command) {
		return nil, fmt.Errorf("ircmsg: invalid command %q", m.Command)
	}

	if len(m.Params) > maxParams {
		return nil, fmt.Errorf("ircmsg: %d parameters, over the limit of %d", len(m.Params), maxParams)
	}

	for i, param := range m.Params {
		middle := i < len(m.Params)-1
		if strings.ContainsAny(param, unsafeChars) ||
			middle && (param == "" || param[0] == ':' || strings.IndexByte(param, space) >= 0) {
			return nil, fmt.Errorf("ircmsg: invalid parameter %d: %q", i, param)
		}
	}

	out, start := m.build()
	// start also counts the '@' and the space after the tags
	if server {
		if start > maxTags {
			return nil, fmt.Errorf("ircmsg: tags are %d bytes with the '@' and space, over the %d-byte limit", start, maxTags)
		}
	} else if data := start - 2; data > maxTagData {
		return nil, fmt.Errorf("ircmsg: tags are %d bytes, over the %d-byte limit for clients", data, maxTagData)
	}
	if n := len(out) - start; n > maxLength {
		return nil, fmt.Errorf("ircmsg: message is %d bytes, over the %d-byte limit", n, maxLength)
	}
	return out, nil
}

// validCommand reports whether c is a command as RFC 1459 defines it: one or
// more letters, or three digits.
func validCommand(c string) bool {
	letters, digits := 0, 0
	for i := 0; i < len(c); i++ {
		switch {
		case 'a' <= c[i] && c[i] <= 'z', 'A' <= c[i] && c[i] <= 'Z':
			letters++
		case '0' <= c[i] && c[i] <= '9':
			digits++
		default:
			return false
		}
	}
	return letters > 0 && digits == 0 || letters == 0 && digits == 3
}

// validTagKey reports whether k is a tag key as IRCv3 defines it: an optional
// '+', an optional vendor and '/', and a name. The vendor is a DNS name, as
// validVendor checks. The name is made of ASCII letters, digits, hyphens and
// dots: the grammar leaves dots out, but the spec's advice for versioning
// names gives "draft/foo-0.2".
//
// ParseMessage doesn't use this: IRCv3 forbids rejecting a message for an
// invalid key, so it accepts any key that isn't empty.
func validTagKey(k string) bool {
	k = strings.TrimPrefix(k, "+")
	if i := strings.IndexByte(k, '/'); i >= 0 {
		if !validVendor(k[:i]) {
			return false
		}
		k = k[i+1:]
	}
	return tagKeyChars(k, true)
}

// validVendor reports whether v is a DNS name (RFC 1123 section 2.1): at most
// 253 bytes, in labels of 1 to 63 ASCII letters, digits and hyphens, separated
// by dots, with no hyphen at the start or end of a label.
func validVendor(v string) bool {
	if len(v) > 253 {
		return false
	}
	for _, label := range strings.Split(v, ".") {
		if len(label) > 63 || !tagKeyChars(label, false) || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

// tagKeyChars reports whether s is not empty and holds only ASCII letters,
// digits, hyphens and, if dots is true, dots.
func tagKeyChars(s string, dots bool) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '-':
		case c == '.' && dots:
		default:
			return false
		}
	}
	return true
}
