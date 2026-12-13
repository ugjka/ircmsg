// Copyright 2014 Vic Demuzere
// Copyright 2020 Ugis Germanis
//
// Use of this source code is governed by the MIT license.

// Package ircmsg parses and encodes IRC messages (RFC 1459 and 2812),
// including IRCv3 message tags.
//
// ParseMessage returns nil for a line it can't parse, so check for that first:
//
//	msg := ircmsg.ParseMessage(line)
//	if msg == nil {
//		return // not a valid IRC message
//	}
//	fmt.Println(msg.Command, msg.Params)
//
// To send a message, check it with Validate, then add the line ending, which
// String doesn't:
//
//	msg := &ircmsg.Message{
//		Command: "PRIVMSG",
//		Params:  []string{channel, text},
//	}
//	if err := msg.Validate(); err != nil {
//		return err
//	}
//	fmt.Fprintf(conn, "%s\r\n", msg)
//
// String never fails: it removes CR, LF and NUL and cuts the message at the
// length limit, but sends anything else that is invalid as it is. Validate
// catches those cases.
package ircmsg
