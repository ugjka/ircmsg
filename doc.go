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
// To send a message, use Encode, which returns an error if the message isn't
// valid, and add the line ending:
//
//	msg := &ircmsg.Message{
//		Command: "PRIVMSG",
//		Params:  []string{channel, text},
//	}
//	line, err := msg.Encode()
//	if err != nil {
//		return err
//	}
//	_, err = conn.Write(append(line, '\r', '\n'))
//
// String and Bytes never fail, which suits logging: they remove CR, LF and NUL
// and cut the message at the length limit, but write anything else that is
// invalid as it is.
package ircmsg
