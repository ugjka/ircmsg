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
line, err := msg.Encode()
if err != nil {
	return err // not a valid message, such as a space in a parameter before the last
}
_, err = conn.Write(append(line, '\r', '\n'))
```

`Encode` returns an error if the message isn't valid (see `Validate`), and doesn't add the line ending. A message it accepts is sent exactly as it is. It applies the IRCv3 tag limit for clients; a server, which may send more tag data, uses `EncodeServer` and `ValidateServer`.

`String` and `Bytes` never fail, which suits logging. They remove CR, LF and NUL, so a value can't inject a second command, and cut the message to at most 510 bytes, not counting tags. Anything else invalid is written as it is, and that can change what a receiver reads, so don't use them for sending.

## Warning

We are at v0.0.X, the API is subject to change

## Original source

[https://github.com/sorcix/irc](https://github.com/sorcix/irc)
