# Go **IRC** message parser package

[![Go Reference](https://pkg.go.dev/badge/github.com/ugjka/ircmsg.svg)](https://pkg.go.dev/github.com/ugjka/ircmsg)

Parses and encodes IRC messages (RFC 1459 and 2812), including [IRCv3 message tags](https://ircv3.net/specs/extensions/message-tags).

## Parsing

```go
msg := ircmsg.ParseMessage(line)
if msg == nil {
	return // not a valid IRC message
}
fmt.Println(msg.Command, msg.Params)

if t, ok := msg.GetTag("time"); ok {
	fmt.Println("sent at", t)
}
```

`ParseMessage` returns nil for a line it can't parse. A message without a prefix has a nil `Prefix`, so check `msg.Prefix != nil` before reading `msg.Name`, `msg.User` or `msg.Host`.

## Sending

```go
msg := &ircmsg.Message{
	Command: "PRIVMSG",
	Params:  []string{channel, text},
}
if err := msg.Validate(); err != nil {
	return err
}
fmt.Fprintf(conn, "%s\r\n", msg)
```

`String` and `Bytes` don't add the line ending, and they never fail. They remove CR, LF and NUL, so a value can't inject a second command, and they cut the message to at most 510 bytes, not counting tags. Anything else invalid is sent as it is, such as a space in a parameter before the last one, and that can change what the receiver reads. Call `Validate` before sending a message built from user input.

## Warning

We are at v0.0.X, the API is subject to change

## Original source

[https://github.com/sorcix/irc](https://github.com/sorcix/irc)
