// Copyright 2014 Vic Demuzere
//
// Use of this source code is governed by the MIT license.

package ircmsg

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func ExampleParseMessage() {
	message := ParseMessage("JOIN #help")

	fmt.Println(message.Params[0])

	// Output: #help
}

func ExampleMessage_String() {
	message := &Message{
		Prefix: &Prefix{
			Name: "sorcix",
			User: "sorcix",
			Host: "myhostname",
		},
		Command: "PRIVMSG",
		Params:  []string{"This is an example!"},
	}

	fmt.Println(message.String())

	// Output: :sorcix!sorcix@myhostname PRIVMSG :This is an example!
}

var messageTests = [...]*struct {
	parsed     *Message
	rawMessage string
	rawPrefix  string
	hostmask   bool // Is it very clear that the prefix is a hostname?
	server     bool // Is the prefix a servername?
}{
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "syrk",
				User: "kalt",
				Host: "millennium.stealth.net",
			},
			Command: "QUIT",
			Params:  []string{"Gone to have lunch"},
		},
		rawMessage: ":syrk!kalt@millennium.stealth.net QUIT :Gone to have lunch",
		rawPrefix:  "syrk!kalt@millennium.stealth.net",
		hostmask:   true,
	},
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "Trillian",
			},
			Command: "SQUIT",
			Params:  []string{"cm22.eng.umd.edu", "Server out of control"},
		},
		rawMessage: ":Trillian SQUIT cm22.eng.umd.edu :Server out of control",
		rawPrefix:  "Trillian", // an operator's nick in the RFC example, not a server
	},
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "WiZ",
				User: "jto",
				Host: "tolsun.oulu.fi",
			},
			Command: "JOIN",
			Params:  []string{"#Twilight_zone"},
		},
		rawMessage: ":WiZ!jto@tolsun.oulu.fi JOIN #Twilight_zone",
		rawPrefix:  "WiZ!jto@tolsun.oulu.fi",
		hostmask:   true,
	},
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "WiZ",
				User: "jto",
				Host: "tolsun.oulu.fi",
			},
			Command: "PART",
			Params:  []string{"#playzone", "I lost"},
		},
		rawMessage: ":WiZ!jto@tolsun.oulu.fi PART #playzone :I lost",
		rawPrefix:  "WiZ!jto@tolsun.oulu.fi",
		hostmask:   true,
	},
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "WiZ",
				User: "jto",
				Host: "tolsun.oulu.fi",
			},
			Command: "MODE",
			Params:  []string{"#eu-opers", "-l"},
		},
		rawMessage: ":WiZ!jto@tolsun.oulu.fi MODE #eu-opers -l",
		rawPrefix:  "WiZ!jto@tolsun.oulu.fi",
		hostmask:   true,
	},
	{
		parsed: &Message{
			Command: "MODE",
			Params:  []string{"&oulu", "+b", "*!*@*.edu", "+e", "*!*@*.bu.edu"},
		},
		rawMessage: "MODE &oulu +b *!*@*.edu +e *!*@*.bu.edu",
	},
	{
		parsed: &Message{
			Command: "PRIVMSG",
			Params:  []string{"#channel", "Message with :colons!"},
		},
		rawMessage: "PRIVMSG #channel :Message with :colons!",
	},
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "irc.vives.lan",
			},
			Command: "251",
			Params:  []string{"test", "There are 2 users and 0 services on 1 servers"},
		},
		rawMessage: ":irc.vives.lan 251 test :There are 2 users and 0 services on 1 servers",
		rawPrefix:  "irc.vives.lan",
		server:     true,
	},
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "irc.vives.lan",
			},
			Command: "376",
			Params:  []string{"test", "End of MOTD command"},
		},
		rawMessage: ":irc.vives.lan 376 test :End of MOTD command",
		rawPrefix:  "irc.vives.lan",
		server:     true,
	},
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "irc.vives.lan",
			},
			Command: "250",
			Params:  []string{"test", "Highest connection count: 1 (1 connections received)"},
		},
		rawMessage: ":irc.vives.lan 250 test :Highest connection count: 1 (1 connections received)",
		rawPrefix:  "irc.vives.lan",
		server:     true,
	},
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "sorcix",
				User: "~sorcix",
				Host: "sorcix.users.quakenet.org",
			},
			Command: "PRIVMSG",
			Params:  []string{"#viveslan", "\001ACTION is testing CTCP messages!\001"},
		},
		rawMessage: ":sorcix!~sorcix@sorcix.users.quakenet.org PRIVMSG #viveslan :\001ACTION is testing CTCP messages!\001",
		rawPrefix:  "sorcix!~sorcix@sorcix.users.quakenet.org",
		hostmask:   true,
	},
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "sorcix",
				User: "~sorcix",
				Host: "sorcix.users.quakenet.org",
			},
			Command: "NOTICE",
			Params:  []string{"midnightfox", "\001PONG 1234567890\001"},
		},
		rawMessage: ":sorcix!~sorcix@sorcix.users.quakenet.org NOTICE midnightfox :\001PONG 1234567890\001",
		rawPrefix:  "sorcix!~sorcix@sorcix.users.quakenet.org",
		hostmask:   true,
	},
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "a",
				User: "b",
				Host: "c",
			},
			Command: "QUIT",
		},
		rawMessage: ":a!b@c QUIT",
		rawPrefix:  "a!b@c",
		hostmask:   true,
	},
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "a",
				User: "b",
			},
			Command: "PRIVMSG",
			Params:  []string{"message"},
		},
		rawMessage: ":a!b PRIVMSG message",
		rawPrefix:  "a!b",
	},
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "a",
				Host: "c",
			},
			Command: "NOTICE",
			Params:  []string{":::Hey!"},
		},
		rawMessage: ":a@c NOTICE ::::Hey!",
		rawPrefix:  "a@c",
	},
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "nick",
			},
			Command: "PRIVMSG",
			Params:  []string{"$@", "This message contains a\ttab!"},
		},
		rawMessage: ":nick PRIVMSG $@ :This message contains a\ttab!",
		rawPrefix:  "nick",
	},
	{
		rawMessage: ": PRIVMSG test :Invalid message with empty prefix.",
		rawPrefix:  "",
	},
	{
		rawMessage: ":  PRIVMSG test :Invalid message with space prefix",
		rawPrefix:  " ",
	},
	{
		parsed: &Message{
			Command: "TOPIC",
			Params:  []string{"#foo", ""},
		},
		rawMessage: "TOPIC #foo :",
		rawPrefix:  "",
	},
	{
		parsed: &Message{
			Prefix: &Prefix{
				Name: "name",
				User: "user",
				Host: "example.org",
			},
			Command: "PRIVMSG",
			Params:  []string{"#test", "Message with spaces at the end!  "},
		},
		rawMessage: ":name!user@example.org PRIVMSG #test :Message with spaces at the end!  ",
		rawPrefix:  "name!user@example.org",
		hostmask:   true,
	},
	{
		parsed: &Message{
			Command: "PASS",
			Params:  []string{"oauth:token_goes_here"},
		},
		rawMessage: "PASS oauth:token_goes_here",
		rawPrefix:  "",
	},
	{
		parsed: &Message{
			Command: "PRIVMSG",
			Params:  []string{"#some:channel", "http://example.com"},
		},
		rawMessage: "PRIVMSG #some:channel http://example.com",
		rawPrefix:  "",
	},
	{
		parsed: &Message{
			Tags: Tags{"id": "123"},
			Prefix: &Prefix{
				Name: "nick",
				User: "user",
				Host: "host",
			},
			Command: "PRIVMSG",
			Params:  []string{"#chan", "hello there"},
		},
		rawMessage: "@id=123 :nick!user@host PRIVMSG #chan :hello there",
		rawPrefix:  "nick!user@host",
		hostmask:   true,
	},
	{
		parsed: &Message{
			Tags:    Tags{"msg": "a b;c"},
			Command: "PING",
			Params:  []string{"srv"},
		},
		rawMessage: `@msg=a\sb\:c PING srv`,
	},
	{
		// Several tags are written sorted by key.
		parsed: &Message{
			Tags: Tags{"b": "x y", "c": "", "a": "1"},
			Prefix: &Prefix{
				Name: "irc.example.org",
			},
			Command: "NOTICE",
			Params:  []string{"*", "hello there"},
		},
		rawMessage: `@a=1;b=x\sy;c :irc.example.org NOTICE * :hello there`,
		rawPrefix:  "irc.example.org",
		server:     true,
	},
}

// -----
// PREFIX
// -----

func TestPrefix_IsHostmask(t *testing.T) {

	for i, test := range messageTests {

		// Skip tests that have no prefix
		if test.parsed == nil || test.parsed.Prefix == nil {
			continue
		}

		if test.hostmask && !test.parsed.Prefix.IsHostmask() {
			t.Errorf("Prefix %d should be recognized as a hostmask!", i)
		}

	}
}

func TestPrefix_IsServer(t *testing.T) {

	for i, test := range messageTests {

		// Skip tests that have no prefix
		if test.parsed == nil || test.parsed.Prefix == nil {
			continue
		}

		if got := test.parsed.Prefix.IsServer(); got != test.server {
			t.Errorf("Prefix %d %q: IsServer() = %v, want %v", i, test.rawPrefix, got, test.server)
		}

	}

	// A server name has a dot, which a nick can't have
	for _, test := range []struct {
		prefix string
		server bool
	}{
		{"irc.libera.chat", true},
		{"*.libera.chat", true}, // a hidden server name
		{"tmi.twitch.tv", true},
		{"nick", false},
		{"Trillian", false},
		{"localhost", false}, // no dot, so read as a nick
		{"nick!user@host.example", false},
		{"nick@host.example", false},
		{"services.!user@host", false}, // a user makes it a hostmask, dot or not
	} {
		if got := ParsePrefix(test.prefix).IsServer(); got != test.server {
			t.Errorf("ParsePrefix(%q).IsServer() = %v, want %v", test.prefix, got, test.server)
		}
	}
}

func TestPrefix_String(t *testing.T) {
	var s string

	for i, test := range messageTests {

		// Skip tests that have no prefix
		if test.parsed == nil || test.parsed.Prefix == nil {
			continue
		}

		// Convert the prefix
		s = test.parsed.Prefix.String()

		// Result should be the same as the value in rawMessage.
		if s != test.rawPrefix {
			t.Errorf("Failed to stringify prefix %d:", i)
			t.Logf("Output: %s", s)
			t.Logf("Expected: %s", test.rawPrefix)
		}

		if b := string(test.parsed.Prefix.Bytes()); b != test.rawPrefix {
			t.Errorf("Failed to convert prefix %d to bytes: got %q, want %q", i, b, test.rawPrefix)
		}
	}
}

func TestPrefix_Len(t *testing.T) {
	var l int

	for i, test := range messageTests {

		// Skip tests that have no prefix
		if test.parsed == nil || test.parsed.Prefix == nil {
			continue
		}

		l = test.parsed.Prefix.Len()

		// Result should be the same as the value in rawMessage.
		if l != len(test.rawPrefix) {
			t.Errorf("Failed to calculate prefix length %d:", i)
			t.Logf("Output: %d", l)
			t.Logf("Expected: %d", len(test.rawPrefix))
		}
	}
}

func TestParsePrefix(t *testing.T) {
	var p *Prefix

	for i, test := range messageTests {

		// Skip tests that have no prefix
		if test.parsed == nil || test.parsed.Prefix == nil {
			continue
		}

		// Parse the prefix
		p = ParsePrefix(test.rawPrefix)

		// Result struct should be the same as the value in parsed.
		if *p != *test.parsed.Prefix {
			t.Errorf("Failed to parse prefix %d:", i)
			t.Logf("Output: %#v", p)
			t.Logf("Expected: %#v", test.parsed.Prefix)
		}
	}
}

func TestPrefix_Nil(t *testing.T) {
	m := ParseMessage("PING :srv")
	if m.Prefix != nil {
		t.Fatalf("Expected no prefix, got %#v", m.Prefix)
	}

	// Methods promoted to Message must not panic when there is no prefix.
	if m.IsServer() || m.IsHostmask() {
		t.Errorf("A missing prefix must be neither a server nor a hostmask")
	}

	var p *Prefix
	if p.String() != "" || p.Bytes() != nil || p.Len() != 0 {
		t.Errorf("A nil prefix must be empty: String=%q Bytes=%q Len=%d", p.String(), p.Bytes(), p.Len())
	}
}

// TestPrefix_UnsafeChars checks that String, Bytes and Len remove CR, LF and
// NUL, as a message does when it writes the prefix, and that IsHostmask and
// IsServer agree with what String writes.
func TestPrefix_UnsafeChars(t *testing.T) {
	tests := []struct {
		prefix *Prefix
		want   string
	}{
		{&Prefix{Name: "ni\rck", User: "us\ner", Host: "ho\x00st"}, "nick!user@host"},
		{&Prefix{Name: "nick", User: "\r\n", Host: "host"}, "nick@host"}, // empty user: no '!'
		{&Prefix{Name: "nick", User: "user", Host: "\x00"}, "nick!user"}, // empty host: no '@'
		{&Prefix{Name: "\r\n"}, ""},
		{&Prefix{Name: "\r", User: "u", Host: "h"}, "!u@h"},                             // no name: not a hostmask
		{&Prefix{Name: "n", User: "\r", Host: "h"}, "n@h"},                              // not a hostmask
		{&Prefix{Name: "irc.example.org", User: "\r", Host: "\x00"}, "irc.example.org"}, // a server
	}
	for _, test := range tests {
		p := test.prefix
		if got, want := p.IsHostmask(), ParsePrefix(test.want).IsHostmask(); got != want {
			t.Errorf("%#v: IsHostmask() = %v, but %q is %v", p, got, test.want, want)
		}
		if got, want := p.IsServer(), ParsePrefix(test.want).IsServer(); got != want {
			t.Errorf("%#v: IsServer() = %v, but %q is %v", p, got, test.want, want)
		}
		if s := p.String(); s != test.want {
			t.Errorf("%#v: String() = %q, want %q", p, s, test.want)
		}
		if b := string(p.Bytes()); b != test.want {
			t.Errorf("%#v: Bytes() = %q, want %q", p, b, test.want)
		}
		if n := p.Len(); n != len(test.want) {
			t.Errorf("%#v: Len() = %d, want %d", p, n, len(test.want))
		}
		m := &Message{Prefix: p, Command: "PING"}
		if s, want := m.String(), ":"+test.want+" PING"; s != want {
			t.Errorf("%#v: message String() = %q, want %q", p, s, want)
		}
	}
}

// -----
// MESSAGE
// -----

func TestMessage_String(t *testing.T) {
	var s string

	for i, test := range messageTests {

		// Skip tests that have no valid struct
		if test.parsed == nil {
			continue
		}

		// Convert the prefix
		s = test.parsed.String()

		// Result should be the same as the value in rawMessage.
		if s != test.rawMessage {
			t.Errorf("Failed to stringify message %d:", i)
			t.Logf("Output: %s", s)
			t.Logf("Expected: %s", test.rawMessage)
		}
	}
}

func TestMessage_Len(t *testing.T) {
	var l int

	for i, test := range messageTests {

		// Skip tests that have no valid struct
		if test.parsed == nil {
			continue
		}

		l = test.parsed.Len()

		// Result should be the same as the value in rawMessage.
		if l != len(test.rawMessage) {
			t.Errorf("Failed to calculate message length %d:", i)
			t.Logf("Output: %d", l)
			t.Logf("Expected: %d", len(test.rawMessage))
		}
	}
}

func TestMessage_Param(t *testing.T) {
	msg := &Message{
		Params: []string{"foo", "bar", "baz"},
	}

	tests := [...]struct {
		i     int
		value string
	}{
		{i: 0, value: "foo"},
		{i: 2, value: "baz"},
		{i: 99, value: ""},
		{i: -1, value: ""},
	}
	for i, test := range tests {
		p := msg.Param(test.i)
		if p != test.value {
			t.Errorf("Failed to get parameter: %d", i)
			t.Logf("Output: %s", p)
			t.Logf("Expected: %s", test.value)
		}
	}
}

func TestParseMessage(t *testing.T) {
	var p *Message

	for i, test := range messageTests {

		// Parse the prefix
		p = ParseMessage(test.rawMessage)

		// Result struct should be the same as the value in parsed.
		if !reflect.DeepEqual(p, test.parsed) {
			t.Errorf("Failed to parse message %d:", i)
			t.Logf("Output: %#v", p)
			t.Logf("Expected: %#v", test.parsed)
		}
	}
}

// parseTest is a parsing test case. Unlike messageTests, these are not checked
// against an exact String output or Len, so they can cover messages that encode
// differently from their input, such as extra spaces or a ':' that isn't
// needed.
type parseTest struct {
	raw    string
	parsed *Message // nil if raw is invalid
}

// checkParse parses each raw message and, if it is valid, checks that encoding
// and parsing it again gives the same message.
func checkParse(t *testing.T, tests []parseTest) {
	t.Helper()
	for _, test := range tests {
		p := ParseMessage(test.raw)
		if !reflect.DeepEqual(p, test.parsed) {
			t.Errorf("Failed to parse %q:", test.raw)
			t.Logf("Output: %#v", p)
			t.Logf("Expected: %#v", test.parsed)
			continue
		}
		if p == nil {
			continue
		}

		s := p.String()
		if again := ParseMessage(s); !reflect.DeepEqual(again, test.parsed) {
			t.Errorf("Failed to round trip %q, encoded as %q:", test.raw, s)
			t.Logf("Output: %#v", again)
			t.Logf("Expected: %#v", test.parsed)
		}
	}
}

func TestParseMessage_Tags(t *testing.T) {
	checkParse(t, []parseTest{
		{
			raw: "@id=123 :nick!user@host PRIVMSG #chan :hi",
			parsed: &Message{
				Tags:    Tags{"id": "123"},
				Prefix:  &Prefix{Name: "nick", User: "user", Host: "host"},
				Command: "PRIVMSG",
				Params:  []string{"#chan", "hi"},
			},
		},
		{
			raw: "@id=123 PING :srv",
			parsed: &Message{
				Tags:    Tags{"id": "123"},
				Command: "PING",
				Params:  []string{"srv"},
			},
		},
		{
			raw: `@a=1;b=x\sy;c :srv NOTICE * :hello there`,
			parsed: &Message{
				Tags:    Tags{"a": "1", "b": "x y", "c": ""},
				Prefix:  &Prefix{Name: "srv"},
				Command: "NOTICE",
				Params:  []string{"*", "hello there"},
			},
		},
		{
			raw:    "@;a=1; PING x",
			parsed: &Message{Tags: Tags{"a": "1"}, Command: "PING", Params: []string{"x"}},
		},
		// IRCv3: an invalid tag key must not make the message invalid, even
		// when no valid tag is left
		{raw: "@; PING x", parsed: &Message{Command: "PING", Params: []string{"x"}}},
		{raw: "@=x PING x", parsed: &Message{Command: "PING", Params: []string{"x"}}},
		{raw: "@ PING x", parsed: &Message{Command: "PING", Params: []string{"x"}}},
		{
			raw:    "@=x;; :srv PING x",
			parsed: &Message{Prefix: &Prefix{Name: "srv"}, Command: "PING", Params: []string{"x"}},
		},
		{raw: "@id=123 "},                    // nothing after the tags
		{raw: "@id=123 :nick"},               // no space after the prefix
		{raw: "@id=123 : PRIVMSG #chan :hi"}, // empty prefix
		{raw: "@id=123"},                     // no space after the tags
		{raw: "@ "},                          // nothing after an empty tag
		{raw: "@;"},
	})
}

func TestParseTags(t *testing.T) {
	tests := []struct {
		raw  string
		tags Tags
	}{
		{`k=a\bc`, Tags{"k": "abc"}},            // unknown escape: the backslash is dropped
		{`k=abc\`, Tags{"k": "abc"}},            // lone backslash at the end is dropped
		{`k=a\\sb`, Tags{"k": `a\sb`}},          // escaped backslash, then a plain 's'
		{`k=\:\s\r\n\\`, Tags{"k": "; \r\n\\"}}, // every defined escape
		{"a=1;;b=2;", Tags{"a": "1", "b": "2"}}, // empty tags are skipped
		{"=1;a", Tags{"a": ""}},                 // so is a tag with no key
	}
	for _, test := range tests {
		if got := ParseTags(test.raw); !reflect.DeepEqual(got, test.tags) {
			t.Errorf("ParseTags(%q) = %#v, want %#v", test.raw, got, test.tags)
		}
	}
}

func TestParseMessage_Spaces(t *testing.T) {
	params := []string{"#chan", "hello there"}
	checkParse(t, []parseTest{
		{
			raw:    ":nick  PRIVMSG #chan :hello there",
			parsed: &Message{Prefix: &Prefix{Name: "nick"}, Command: "PRIVMSG", Params: params},
		},
		{
			raw:    "  PRIVMSG #chan :hello there",
			parsed: &Message{Command: "PRIVMSG", Params: params},
		},
		{
			raw:    "@a=b  PRIVMSG #chan :hello there",
			parsed: &Message{Tags: Tags{"a": "b"}, Command: "PRIVMSG", Params: params},
		},
		{
			raw:    "  @a=b  :nick  PRIVMSG #chan :hello there",
			parsed: &Message{Tags: Tags{"a": "b"}, Prefix: &Prefix{Name: "nick"}, Command: "PRIVMSG", Params: params},
		},
		{
			// A run of spaces between params is one separator (RFC 1459).
			raw:    "TEST $@  param Trailing",
			parsed: &Message{Command: "TEST", Params: []string{"$@", "param", "Trailing"}},
		},
		{
			raw:    "PING  x",
			parsed: &Message{Command: "PING", Params: []string{"x"}},
		},
		{
			raw:    "CMD a  :b c",
			parsed: &Message{Command: "CMD", Params: []string{"a", "b c"}},
		},
		{
			// Spaces at the end don't start another parameter.
			raw:    "MODE #chan +o nick  ",
			parsed: &Message{Command: "MODE", Params: []string{"#chan", "+o", "nick"}},
		},
		{
			raw:    "PING ",
			parsed: &Message{Command: "PING"},
		},
		{raw: ":nick "}, // no command
		{raw: "@a=b  "}, // no command
		{raw: "   "},    // nothing at all
	})
}

// TestParseMessage_Params checks the RFC 2812 limit of 15 parameters:
// everything after the 14th middle parameter is the last one, with or without
// a ':' before it.
func TestParseMessage_Params(t *testing.T) {
	const mids = "a b c d e f g h i j k l m n" // 14 middle params
	with := func(last ...string) []string { return append(strings.Split(mids, " "), last...) }
	msg := func(params ...string) *Message { return &Message{Command: "CMD", Params: params} }
	checkParse(t, []parseTest{
		{raw: "CMD " + mids + " rest of line", parsed: msg(with("rest of line")...)},
		{raw: "CMD " + mids + " o p", parsed: msg(with("o p")...)}, // 16 words
		{raw: "CMD " + mids + " o", parsed: msg(with("o")...)},     // 15 words, as before
		{raw: "CMD " + mids + " :rest", parsed: msg(with("rest")...)},
		{raw: "CMD " + mids + " ::x", parsed: msg(with(":x")...)},
		{raw: "CMD " + mids + "   rest", parsed: msg(with("rest")...)},     // spaces before it are skipped
		{raw: "CMD " + mids + " a :b c ", parsed: msg(with("a :b c ")...)}, // all of it, as it is
		{raw: "CMD " + mids + " :", parsed: msg(with("")...)},
		{raw: "CMD " + mids + "   ", parsed: msg(with()...)}, // nothing after the 14th
		{
			raw:    "CMD a b c d e f g h i j k l m x :y z", // 13 middles, then as usual
			parsed: msg("a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "x", "y z"),
		},
	})
}

// TestParseMessage_Command checks that the command is uppercased, and that a
// command that isn't letters or three digits makes the message invalid.
func TestParseMessage_Command(t *testing.T) {
	checkParse(t, []parseTest{
		{raw: "PrivMsg #a :hi", parsed: &Message{Command: "PRIVMSG", Params: []string{"#a", "hi"}}},
		{raw: "001 me", parsed: &Message{Command: "001", Params: []string{"me"}}},
		{raw: "a", parsed: &Message{Command: "A"}}, // one letter is a valid command
		{raw: "a\r\n", parsed: &Message{Command: "A"}},
		{raw: " a", parsed: &Message{Command: "A"}},
		{raw: ":srv 005 me :are supported", parsed: &Message{
			Prefix: &Prefix{Name: "srv"}, Command: "005", Params: []string{"me", "are supported"},
		}},
		{raw: ":"}, // empty prefix, no command
		{raw: "@"}, // no space after the tags, no command
		// Not letters or three digits. strings.ToUpper would have turned the
		// first two into the real commands INFO and STATS.
		{raw: "ınfo x"},  // dotless i
		{raw: "ſtats x"}, // long s
		{raw: "\xffcmd x"},
		{raw: "P1NG x"},
		{raw: "PRIV-MSG #a :hi"},
		{raw: "01 x"},
		{raw: "0001 x"},
		{raw: "!!! x"},
		{raw: ":nick !x y"},
		{raw: "@a=1 @b=2 PING"}, // a second tags section isn't a command
	})
}

func TestTags_Escaping(t *testing.T) {
	// Values are escaped on output.
	if s := (Tags{"k": "a; b\\"}).String(); s != `@k=a\:\sb\\` {
		t.Errorf("Failed to escape tag value: got %q, want %q", s, `@k=a\:\sb\\`)
	}

	// Every escaped character survives a round trip, including a literal
	// backslash followed by 's'.
	in := Tags{"a": "semi; space\r\nback\\slash \\s", "b": "plain"}
	if out := ParseTags(in.String()[1:]); !reflect.DeepEqual(out, in) {
		t.Errorf("Tag round trip failed: got %#v, want %#v", out, in)
	}

	// Escaped CR/LF in a value or a key must never reach the output as a
	// real line break, or re-sending the message would inject a command.
	m := ParseMessage(`@x=a\r\nQUIT\s:pwned;y\r\n=1 PRIVMSG #chan :hi`)
	if s := m.String(); strings.ContainsAny(s, "\r\n") {
		t.Errorf("Line break in re-encoded message: %q", s)
	}
}

func TestMessage_LengthLimit(t *testing.T) {
	tags := Tags{}
	for i := 0; i < 50; i++ {
		tags[fmt.Sprintf("key%02d", i)] = "0123456789"
	}
	tagsLen := len(tags.String()) + 1 // plus the space after the tags

	// Without tags, the message is cut to maxLength.
	long := &Message{Command: "PRIVMSG", Params: []string{"#chan", strings.Repeat("x", 600)}}
	if n := len(long.String()); n != maxLength {
		t.Errorf("Long message is %d bytes, want %d", n, maxLength)
	}

	// Tags don't count toward the limit, so the same cut happens after them.
	long.Tags = tags
	if n := len(long.String()) - tagsLen; n != maxLength {
		t.Errorf("Long tagged message is %d bytes after the tags, want %d", n, maxLength)
	}

	// A short message with long tags is not cut at all.
	short := &Message{Tags: tags, Command: "PING", Params: []string{"srv"}}
	if p := ParseMessage(short.String()); !reflect.DeepEqual(p, short) {
		t.Errorf("Short message with long tags was damaged: %q", short.String())
	}

	// The cut doesn't split a UTF-8 character: "PRIVMSG #c " is 11 bytes and
	// each "ā" is 2, so byte 510 falls inside one and the cut moves back.
	utf := &Message{Command: "PRIVMSG", Params: []string{"#c", strings.Repeat("ā", 300)}}
	if s := utf.String(); !utf8.ValidString(s) || len(s) != maxLength-1 {
		t.Errorf("UTF-8 message cut badly: %d bytes, valid UTF-8: %v", len(s), utf8.ValidString(s))
	}

	// Text in other encodings is cut exactly at the limit.
	latin1 := &Message{Command: "PRIVMSG", Params: []string{"#c", strings.Repeat("\xe9", 600)}}
	if n := len(latin1.String()); n != maxLength {
		t.Errorf("Latin-1 message is %d bytes, want %d", n, maxLength)
	}
}

func TestMessage_EmptyTags(t *testing.T) {
	tests := []struct {
		tags     Tags
		wantTags string // Tags.String
		want     string // Message.String
	}{
		{nil, "", "PING x"},
		{Tags{}, "", "PING x"},
		{Tags{"": ""}, "", "PING x"},
		{Tags{"": "v"}, "", "PING x"},
		{Tags{"\r\n": "v"}, "", "PING x"},
		{Tags{"": "", "a": "1"}, "@a=1", "@a=1 PING x"},
	}
	for _, test := range tests {
		if s := test.tags.String(); s != test.wantTags {
			t.Errorf("Tags %#v: Tags.String() = %q, want %q", test.tags, s, test.wantTags)
		}
		m := &Message{Tags: test.tags, Command: "PING", Params: []string{"x"}}
		if s := m.String(); s != test.want {
			t.Errorf("Tags %#v: String() = %q, want %q", test.tags, s, test.want)
		}
		if n := m.Len(); n != len(test.want) {
			t.Errorf("Tags %#v: Len() = %d, want %d", test.tags, n, len(test.want))
		}
	}

	// With several tags, skipping the empty key must not leave a stray
	// separator.
	m := &Message{Tags: Tags{"a": "1", "": "", "b": "2"}, Command: "PING"}
	if s := m.String(); s != "@a=1;b=2 PING" {
		t.Errorf("String() = %q, want %q", s, "@a=1;b=2 PING")
	}
}

func TestMessage_UnsafeChars(t *testing.T) {
	tests := []struct {
		msg  *Message
		want string
	}{
		{
			// A line break in a param must not start a second command.
			msg:  &Message{Command: "PRIVMSG", Params: []string{"#chan", "hi\r\nQUIT :bye"}},
			want: "PRIVMSG #chan :hiQUIT :bye",
		},
		{
			// The colon is decided after stripping, so ":x" stays ":x".
			msg:  &Message{Command: "PRIVMSG", Params: []string{"#chan", "\x00:x"}},
			want: "PRIVMSG #chan ::x",
		},
		{
			msg: &Message{
				Prefix:  &Prefix{Name: "ni\rck", Host: "ho\nst"},
				Command: "PRI\x00VMSG",
				Params:  []string{"#ch\r\nan", "hi"},
			},
			want: ":nick@host PRIVMSG #chan hi",
		},
		{
			// Keys lose CR, LF and NUL; values lose NUL and escape CR and LF.
			msg:  &Message{Tags: Tags{"a\r\n": "x\x00\r\ny"}, Command: "PING", Params: []string{"srv"}},
			want: `@a=x\r\ny PING srv`,
		},
		{
			// A key with nothing left is skipped like an empty one.
			msg:  &Message{Tags: Tags{"\r\n": "v"}, Command: "PING", Params: []string{"srv"}},
			want: "PING srv",
		},
		{
			// A key that becomes the same as another is skipped: a key that
			// needed no change wins, wherever it sorts.
			msg:  &Message{Tags: Tags{"a": "1", "a\r": "2", "\ra": "3"}, Command: "PING"},
			want: "@a=1 PING",
		},
		{
			// Otherwise the first in sorted order wins: "a\n" sorts before "a\r".
			msg:  &Message{Tags: Tags{"a\r": "1", "a\n": "2", "b": "3"}, Command: "PING"},
			want: "@a=2;b=3 PING",
		},
		{
			// An empty user is left out with its '!'.
			msg:  &Message{Prefix: &Prefix{Name: "nick", User: "\r\n", Host: "host"}, Command: "PING"},
			want: ":nick@host PING",
		},
	}
	for _, test := range tests {
		if s := test.msg.String(); s != test.want {
			t.Errorf("String() = %q, want %q", s, test.want)
		}
		if n := test.msg.Len(); n != len(test.want) {
			t.Errorf("Len() = %d, want %d for %q", n, len(test.want), test.want)
		}
	}
}

func TestMessage_Validate(t *testing.T) {
	// Each test changes one thing in a valid message.
	valid := func() *Message {
		return &Message{
			Tags:    Tags{"time": "12:00", "msg": "a b;c\r\n"}, // escaped, so fine
			Prefix:  &Prefix{Name: "nick", User: "user", Host: "host"},
			Command: "PRIVMSG",
			Params:  []string{"#chan", ":-) hello there"},
		}
	}
	tests := []struct {
		name  string
		edit  func(m *Message)
		valid bool
	}{
		{"unchanged", func(m *Message) {}, true},
		{"no tags or prefix", func(m *Message) { m.Tags, m.Prefix = nil, nil }, true},
		{"numeric command", func(m *Message) { m.Command = "001" }, true},
		{"one-letter command", func(m *Message) { m.Command = "A" }, true},
		{"empty last param", func(m *Message) { m.Params = []string{"#chan", ""} }, true},
		{"15 params", func(m *Message) { m.Params = strings.Split(strings.Repeat("p ", 14)+"p", " ") }, true},
		{"16 params", func(m *Message) { m.Params = strings.Split(strings.Repeat("p ", 15)+"p", " ") }, false},
		{"empty command", func(m *Message) { m.Command = "" }, false},
		{"space in command", func(m *Message) { m.Command = "PRIV MSG" }, false},
		{"letters and digits in command", func(m *Message) { m.Command = "P1NG" }, false},
		{"four-digit numeric", func(m *Message) { m.Command = "0001" }, false},
		{"empty prefix name", func(m *Message) { m.Prefix.Name = "" }, false},
		{"space in prefix", func(m *Message) { m.Prefix.Host = "ho st" }, false},
		{"CR in prefix", func(m *Message) { m.Prefix.User = "us\rer" }, false},
		{"'@' in prefix user", func(m *Message) { m.Prefix.User = "u@x" }, false},
		{"whole mask in prefix name", func(m *Message) { m.Prefix = &Prefix{Name: "nick!user@host"} }, false},
		{"empty middle param", func(m *Message) { m.Params = []string{"", "x"} }, false},
		{"space in middle param", func(m *Message) { m.Params = []string{"two words", "x"} }, false},
		{"middle param starts with a colon", func(m *Message) { m.Params = []string{":x", "y"} }, false},
		{"LF in last param", func(m *Message) { m.Params = []string{"#chan", "hi\nQUIT"} }, false},
		{"empty tag key", func(m *Message) { m.Tags[""] = "x" }, false},
		{"space in tag key", func(m *Message) { m.Tags["a b"] = "x" }, false},
		{"NUL in tag value", func(m *Message) { m.Tags["k"] = "a\x00b" }, false},
		{"UTF-8 tag value", func(m *Message) { m.Tags["k"] = "café 😀" }, true},
		{"invalid byte in tag value", func(m *Message) { m.Tags["k"] = "\xff" }, false},
		{"Latin-1 tag value", func(m *Message) { m.Tags["k"] = "caf\xe9" }, false},
		{"surrogate in tag value", func(m *Message) { m.Tags["k"] = "\xed\xa0\x80" }, false},
		{"cut UTF-8 in tag value", func(m *Message) { m.Tags["k"] = "😀"[:3] }, false},
		{"invalid UTF-8 in last param", func(m *Message) { m.Params[1] = "caf\xe9" }, true}, // only tags must be UTF-8
		{"over the length limit", func(m *Message) { m.Params[1] = strings.Repeat("x", 500) }, false},
		// "k=" plus the value: 4094 bytes of tag data is the most a client may send.
		{"4094 bytes of tag data", func(m *Message) { m.Tags = Tags{"k": strings.Repeat("x", 4092)} }, true},
		{"4095 bytes of tag data", func(m *Message) { m.Tags = Tags{"k": strings.Repeat("x", 4093)} }, false},
	}
	for _, test := range tests {
		m := valid()
		test.edit(m)
		err := m.Validate()
		if (err == nil) != test.valid {
			t.Errorf("%s: Validate() = %v, want valid: %v", test.name, err, test.valid)
		}

		// Encode gives the same error, or the same line as String
		b, encErr := m.Encode()
		switch {
		case fmt.Sprint(encErr) != fmt.Sprint(err):
			t.Errorf("%s: Encode() error = %v, Validate() = %v", test.name, encErr, err)
		case err != nil && b != nil:
			t.Errorf("%s: Encode() = %q with error %v, want nil", test.name, b, err)
		case err == nil && string(b) != m.String():
			t.Errorf("%s: Encode() = %q, String() = %q", test.name, b, m.String())
		}
	}
}

// TestMessage_ValidateServer checks the server limit for tags: 8191 bytes, the
// '@' and the space after the tags included. Everything else is checked as
// Validate does.
func TestMessage_ValidateServer(t *testing.T) {
	// "@k=" plus the value plus " " is n+4 bytes
	tagged := func(n int) *Message {
		return &Message{Tags: Tags{"k": strings.Repeat("x", n)}, Command: "PING", Params: []string{"srv"}}
	}
	tests := []struct {
		name           string
		msg            *Message
		client, server bool
	}{
		{"no tags", &Message{Command: "PING", Params: []string{"srv"}}, true, true},
		{"4094 bytes of tag data", tagged(4092), true, true},
		{"4095 bytes of tag data", tagged(4093), false, true},
		{"8191-byte tags section", tagged(8187), false, true},
		{"8192-byte tags section", tagged(8188), false, false},
		{"space in middle param", &Message{Command: "PRIVMSG", Params: []string{"#a b", "hi"}}, false, false},
		{"invalid command", &Message{Command: "P1NG"}, false, false},
		{"message over 510 bytes", &Message{Command: "PRIVMSG", Params: []string{"#a", strings.Repeat("x", 510)}}, false, false},
	}
	for _, test := range tests {
		m := test.msg
		if err := m.Validate(); (err == nil) != test.client {
			t.Errorf("%s: Validate() = %v, want valid: %v", test.name, err, test.client)
		}
		err := m.ValidateServer()
		if (err == nil) != test.server {
			t.Errorf("%s: ValidateServer() = %v, want valid: %v", test.name, err, test.server)
		}
		b, encErr := m.EncodeServer()
		switch {
		case fmt.Sprint(encErr) != fmt.Sprint(err):
			t.Errorf("%s: EncodeServer() error = %v, ValidateServer() = %v", test.name, encErr, err)
		case err != nil && b != nil:
			t.Errorf("%s: EncodeServer() = %q with error %v, want nil", test.name, b, err)
		case err == nil && string(b) != m.String():
			t.Errorf("%s: EncodeServer() = %q, String() = %q", test.name, b, m.String())
		}
	}
}

// TestMessage_Encode checks that Encode refuses what String sends as it is,
// and that its error shows the raw value, CR included.
func TestMessage_Encode(t *testing.T) {
	m := &Message{Command: "PRIVMSG", Params: []string{"two words", "hi"}}
	if s := m.String(); s != "PRIVMSG two words hi" {
		t.Errorf("String() = %q", s)
	}
	if b, err := m.Encode(); err == nil {
		t.Errorf("Encode() = %q, want an error", b)
	}

	m = &Message{Prefix: &Prefix{Name: "ni\rck"}, Command: "PING"}
	_, err := m.Encode()
	if err == nil || !strings.Contains(err.Error(), `"ni\rck"`) {
		t.Errorf("Encode() error = %v, want it to show the name with its CR", err)
	}

	m = &Message{Command: "privmsg", Params: []string{"#chan", "hello there"}}
	b, err := m.Encode()
	if err != nil || string(b) != "privmsg #chan :hello there" {
		t.Errorf("Encode() = %q, %v", b, err)
	}
	if p := ParseMessage(string(b)); p == nil || p.Command != "PRIVMSG" || !reflect.DeepEqual(p.Params, m.Params) {
		t.Errorf("Encode() = %q parses as %#v", b, p)
	}
}

// TestMessage_ValidateTagKeys checks tag keys against the IRCv3 grammar. The
// valid keys include the examples from the spec.
func TestMessage_ValidateTagKeys(t *testing.T) {
	valid := []string{
		"a", "msgid", "A-1", "+typing", "+draft/reply", "draft/multiline-concat",
		"znc.in/server-time", "xn--e1afmkfd.org/foo", "+example.com/foo", "example/bar",
		"draft/foo-0.2",                   // a dot in the name, from the spec's advice on versions
		"0day.example/x", "a-b.example/x", // a label may start with a digit, or hold a hyphen
		"-name", "name-", // the name isn't a DNS label: hyphens anywhere
		strings.Repeat("a", 63) + ".example/x",
		strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 61) + "/x", // 253 bytes
	}
	invalid := []string{
		"", "+", "++a", "a+b", "x/+y", // '+' only once, at the start
		"/a", "a/", "+/a", "a/b/c", // vendor and name can't be empty; one '/'
		".com/a", "a..b/c", "a./b", // empty labels in the vendor
		"-a.example/x", "a-.example/x", "example.-com/x", "example.com-/x", // hyphen at a label's edge
		strings.Repeat("a", 64) + ".example/x",                                          // label over 63 bytes
		strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 62) + "/x", // 254 bytes
		"ä", `ä\b`, "a_b", "a:b", "a b", "a=b", "a;b", "a\r", "a\x00",
	}
	for _, keys := range []struct {
		list  []string
		valid bool
	}{{valid, true}, {invalid, false}} {
		for _, k := range keys.list {
			m := &Message{Tags: Tags{k: "v"}, Command: "TAGMSG", Params: []string{"#chan"}}
			if err := m.Validate(); (err == nil) != keys.valid {
				t.Errorf("tag key %q: Validate() = %v, want valid: %v", k, err, keys.valid)
			}
		}
	}
}

// -----
// MESSAGE DECODE -> ENCODE
// -----

func TestMessageDecodeEncode(t *testing.T) {
	var (
		p *Message
		s string
	)

	for i, test := range messageTests {

		// Skip invalid messages
		if test.parsed == nil {
			continue
		}

		// Decode the message, then encode it again.
		p = ParseMessage(test.rawMessage)
		s = p.String()

		// Result struct should be the same as the original.
		if s != test.rawMessage {
			t.Errorf("Message %d failed decode-encode sequence!", i)
		}
	}
}

// -----
// BENCHMARK
// -----

func BenchmarkPrefix_String_short(b *testing.B) {
	b.ReportAllocs()

	prefix := new(Prefix)
	prefix.Name = "Namename"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = prefix.String()
	}
}
func BenchmarkPrefix_String_long(b *testing.B) {
	b.ReportAllocs()

	prefix := new(Prefix)
	prefix.Name = "Namename"
	prefix.User = "Username"
	prefix.Host = "Hostname"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = prefix.String()
	}
}
func BenchmarkParsePrefix_short(b *testing.B) {
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		ParsePrefix("Namename")
	}
}
func BenchmarkParsePrefix_long(b *testing.B) {
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		ParsePrefix("Namename!Username@Hostname")
	}
}
func BenchmarkMessage_String(b *testing.B) {
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_ = messageTests[0].parsed.String()
	}
}
func BenchmarkParseMessage_short(b *testing.B) {
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		ParseMessage("COMMAND arg1 :Message\r\n")
	}
}
func BenchmarkParseMessage_medium(b *testing.B) {
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		ParseMessage(":Namename COMMAND arg6 arg7 :Message message message\r\n")
	}
}
func BenchmarkParseMessage_long(b *testing.B) {
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		ParseMessage(":Namename!username@hostname COMMAND arg1 arg2 arg3 arg4 arg5 arg6 arg7 :Message message message message message\r\n")
	}
}
