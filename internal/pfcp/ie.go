package pfcp

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// IE types used by the UPF (TS 29.244 §8.1.2)
const (
	IECause             = 19
	IENodeID            = 60
	IERecoveryTimeStamp = 96
)

// Cause values (TS 29.244 §8.2.1)
const (
	CauseAccepted        = 1
	CauseRejected        = 64
	CauseSessionNotFound = 65
)

// IE: one Information Element, encoded as TLV:
//
//	[Type: 2 bytes][Length: 2 bytes][Value: Length bytes]
//
// A "grouped" IE (Create PDR, PDI, ...) simply carries more IEs inside its Value.
type IE struct {
	Type  uint16
	Value []byte
}

// ParseIEs splits a byte string into consecutive IEs.
func ParseIEs(b []byte) ([]IE, error) {
	var out []IE
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, fmt.Errorf("truncated IE header (%d bytes left)", len(b))
		}
		t := binary.BigEndian.Uint16(b[0:2])
		l := int(binary.BigEndian.Uint16(b[2:4]))
		if 4+l > len(b) {
			return nil, fmt.Errorf("IE type %d: length %d exceeds remaining %d bytes", t, l, len(b)-4)
		}
		out = append(out, IE{Type: t, Value: b[4 : 4+l]})
		b = b[4+l:]
	}
	return out, nil
}

// Encode builds one IE: type, length, value.
func Encode(t uint16, value []byte) []byte {
	b := make([]byte, 4, 4+len(value))
	binary.BigEndian.PutUint16(b[0:2], t)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(value)))
	return append(b, value...)
}

// Find returns the first IE of type t, or nil.
func Find(ies []IE, t uint16) *IE {
	for i := range ies {
		if ies[i].Type == t {
			return &ies[i]
		}
	}
	return nil
}

// ---------- Cause (19): 1 byte ----------

func NewCause(c uint8) []byte { return Encode(IECause, []byte{c}) }

// ---------- Node ID (60): 1 byte type (0 = IPv4, 1 = IPv6, 2 = FQDN) + address ----------

func NewNodeID(ip net.IP) []byte {
	return Encode(IENodeID, append([]byte{0}, ip.To4()...))
}

// NodeIDString decodes a Node ID IE for logging: "10.200.0.1" or a FQDN.
func NodeIDString(v []byte) string {
	if len(v) < 1 {
		return "?"
	}
	switch v[0] {
	case 0:
		if len(v) >= 5 {
			return net.IP(v[1:5]).String()
		}
	case 1:
		if len(v) >= 17 {
			return net.IP(v[1:17]).String()
		}
	case 2:
		return string(v[1:])
	}
	return fmt.Sprintf("% X", v)
}

// ---------- Recovery Time Stamp (96): 4 bytes, seconds since 1 Jan 1900 (NTP format) ----------
// The peer compares it with the previous value: a change means "I restarted, my old sessions are gone".

const ntpOffset = 2208988800 // seconds between 1900-01-01 and 1970-01-01

func NewRecoveryTimeStamp(t time.Time) []byte {
	v := make([]byte, 4)
	binary.BigEndian.PutUint32(v, uint32(t.Unix()+ntpOffset))
	return Encode(IERecoveryTimeStamp, v)
}

// RecoveryTime decodes a Recovery Time Stamp value.
func RecoveryTime(v []byte) time.Time {
	if len(v) < 4 {
		return time.Time{}
	}
	return time.Unix(int64(binary.BigEndian.Uint32(v))-ntpOffset, 0)
}
