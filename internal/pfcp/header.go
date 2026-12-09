// Package pfcp: hand-written encoder/decoder for the PFCP messages a UPF needs (TS 29.244).
// PFCP runs over UDP 8805 between the SMF (control plane) and the UPF (user plane): the N4 interface.
package pfcp

import (
	"encoding/binary"
	"fmt"
)

const Port = 8805

// Message types (TS 29.244 §7.3)
const (
	MsgHeartbeatReq        = 1
	MsgHeartbeatResp       = 2
	MsgAssociationSetupReq = 5
	MsgAssociationSetupRsp = 6
	MsgSessionEstReq       = 50
	MsgSessionEstResp      = 51
	MsgSessionModReq       = 52
	MsgSessionModResp      = 53
	MsgSessionDelReq       = 54
	MsgSessionDelResp      = 55
)

var msgNames = map[uint8]string{
	1: "Heartbeat Request", 2: "Heartbeat Response",
	5: "Association Setup Request", 6: "Association Setup Response",
	7: "Association Update Request", 9: "Association Release Request",
	50: "Session Establishment Request", 51: "Session Establishment Response",
	52: "Session Modification Request", 53: "Session Modification Response",
	54: "Session Deletion Request", 55: "Session Deletion Response",
	56: "Session Report Request", 57: "Session Report Response",
}

// MsgName returns a readable name for a message type, e.g. "Heartbeat Request (1)".
func MsgName(t uint8) string {
	if n, ok := msgNames[t]; ok {
		return fmt.Sprintf("%s (%d)", n, t)
	}
	return fmt.Sprintf("message type %d", t)
}

// Header: the PFCP header (TS 29.244 §7.2.2).
//
//	byte 0     : 001 (version 1) | 00 spare | FO | MP | S
//	byte 1     : message type
//	byte 2–3   : length of everything after the first 4 bytes
//	byte 4–11  : SEID, only when S = 1 (session messages)
//	next 3     : sequence number (copied from the request into the response)
//	next 1     : spare (or message priority when MP = 1)
//
// Node messages (Heartbeat, Association) have S = 0 → 8-byte header.
// Session messages (Establishment, Modification, Deletion) have S = 1 → 16-byte header.
type Header struct {
	Type    uint8
	HasSEID bool
	SEID    uint64 // the RECEIVER's session ID
	Seq     uint32 // 24 bits
}

// ParseHeader splits one PFCP message into its header and its body (the IEs).
func ParseHeader(b []byte) (Header, []byte, error) {
	var h Header
	if len(b) < 8 {
		return h, nil, fmt.Errorf("PFCP message too short (%d bytes)", len(b))
	}
	if v := b[0] >> 5; v != 1 {
		return h, nil, fmt.Errorf("unsupported PFCP version %d", v)
	}
	h.HasSEID = b[0]&0x01 != 0
	h.Type = b[1]
	length := int(binary.BigEndian.Uint16(b[2:4]))
	if 4+length > len(b) {
		return h, nil, fmt.Errorf("PFCP length %d exceeds datagram (%d bytes)", length, len(b))
	}
	off := 4
	if h.HasSEID {
		if length < 12 {
			return h, nil, fmt.Errorf("PFCP session header too short")
		}
		h.SEID = binary.BigEndian.Uint64(b[4:12])
		off = 12
	}
	h.Seq = uint32(b[off])<<16 | uint32(b[off+1])<<8 | uint32(b[off+2])
	off += 4 // 3 bytes sequence number + 1 spare/priority byte
	return h, b[off : 4+length], nil
}

// Marshal builds a complete PFCP message: header + body.
func (h Header) Marshal(body []byte) []byte {
	hdrLen := 8
	if h.HasSEID {
		hdrLen = 16
	}
	b := make([]byte, hdrLen, hdrLen+len(body))
	b[0] = 0x20 // version 1
	if h.HasSEID {
		b[0] |= 0x01 // S = 1
	}
	b[1] = h.Type
	binary.BigEndian.PutUint16(b[2:4], uint16(hdrLen-4+len(body)))
	off := 4
	if h.HasSEID {
		binary.BigEndian.PutUint64(b[4:12], h.SEID)
		off = 12
	}
	b[off], b[off+1], b[off+2] = byte(h.Seq>>16), byte(h.Seq>>8), byte(h.Seq)
	return append(b, body...)
}
