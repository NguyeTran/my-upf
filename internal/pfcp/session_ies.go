package pfcp

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

// IE types carried by Session Establishment / Modification (TS 29.244 §8.1.2)
const (
	IECreatePDR             = 1
	IEPDI                   = 2
	IECreateFAR             = 3
	IEForwardingParameters  = 4
	IECreateURR             = 6
	IECreateQER             = 7
	IEUpdatePDR             = 9
	IEUpdateFAR             = 10
	IEUpdateForwardingParam = 11
	IEUpdateURR             = 13
	IEUpdateQER             = 14
	IERemovePDR             = 15
	IERemoveFAR             = 16
	IERemoveURR             = 17
	IERemoveQER             = 18
	IESourceInterface       = 20
	IEFTEID                 = 21
	IENetworkInstance       = 22
	IESDFFilter             = 23
	IEPrecedence            = 29
	IEDestinationInterface  = 42
	IEApplyAction           = 44
	IEPDRID                 = 56
	IEFSEID                 = 57
	IEOuterHeaderCreation   = 84
	IEUEIPAddress           = 93
	IEOuterHeaderRemoval    = 95
	IEFARID                 = 108
	IEQERID                 = 109
	IEQFI                   = 124
)

// Uint reads a 1-, 2- or 4-byte big-endian value (PDR ID, FAR ID, Precedence, QFI, interfaces...).
func Uint(v []byte) uint32 {
	var x uint32
	for _, b := range v {
		x = x<<8 | uint32(b)
	}
	return x
}

// Children decodes the IEs inside a grouped IE (Create PDR → PDR ID, PDI, FAR ID, ...).
func (ie IE) Children() []IE {
	c, err := ParseIEs(ie.Value)
	if err != nil {
		fmt.Printf("[N4 ]   ✗ grouped IE %d: %v\n", ie.Type, err)
	}
	return c
}

// ---------- F-SEID (57): flags (bit 2 = V4) | SEID 8 bytes | IPv4 ----------
//
//	00 39 00 0D | 02 | 00 00 00 00 00 00 00 01 | 0A C8 00 01

func NewFSEID(seid uint64, ip net.IP) []byte {
	v := make([]byte, 9, 13)
	v[0] = 0x02
	binary.BigEndian.PutUint64(v[1:9], seid)
	return Encode(IEFSEID, append(v, ip.To4()...))
}

func ParseFSEID(v []byte) (seid uint64, ip net.IP, err error) {
	if len(v) < 9 {
		return 0, nil, fmt.Errorf("F-SEID too short")
	}
	seid = binary.BigEndian.Uint64(v[1:9])
	if v[0]&0x02 != 0 && len(v) >= 13 {
		ip = net.IP(append([]byte(nil), v[9:13]...))
	}
	return seid, ip, nil
}

// ---------- F-TEID (21): flags (bit 1 V4, bit 3 CH) | TEID 4 bytes | IPv4 ----------
//
//	00 15 00 09 | 01 | 00 00 00 01 | C0 A8 38 65      → TEID 1 @ 192.168.56.101
//
// CH = 1 would mean "UPF, choose the TEID yourself". free5GC sends CH = 0: the SMF already chose it.

func ParseFTEID(v []byte) (teid uint32, ip net.IP, choose bool, err error) {
	if len(v) < 1 {
		return 0, nil, false, fmt.Errorf("F-TEID empty")
	}
	if v[0]&0x04 != 0 {
		return 0, nil, true, nil
	}
	if len(v) < 5 {
		return 0, nil, false, fmt.Errorf("F-TEID too short")
	}
	teid = binary.BigEndian.Uint32(v[1:5])
	if v[0]&0x01 != 0 && len(v) >= 9 {
		ip = net.IP(append([]byte(nil), v[5:9]...))
	}
	return teid, ip, false, nil
}

// ---------- UE IP Address (93): flags (bit 2 V4, bit 3 S/D) | IPv4 ----------
//
//	00 5D 00 05 | 06 | 0A 3C 00 01      → 10.60.0.1, S/D = 1: it is the DESTINATION address (downlink PDR)

func ParseUEIP(v []byte) (ip net.IP, isDst bool, err error) {
	if len(v) < 5 || v[0]&0x02 == 0 {
		return nil, false, fmt.Errorf("UE IP Address without IPv4")
	}
	return net.IP(append([]byte(nil), v[1:5]...)), v[0]&0x04 != 0, nil
}

// ---------- Outer Header Creation (84): description 2 bytes | TEID | IPv4 ----------
//
//	00 54 00 0A | 01 00 | 00 00 00 01 | C0 A8 38 66   → GTP-U/UDP/IPv4, TEID 1, to 192.168.56.102

func ParseOHC(v []byte) (teid uint32, ip net.IP, err error) {
	if len(v) < 10 || v[0]&0x01 == 0 {
		return 0, nil, fmt.Errorf("Outer Header Creation is not GTP-U/UDP/IPv4 (% X)", v)
	}
	return binary.BigEndian.Uint32(v[2:6]), net.IP(append([]byte(nil), v[6:10]...)), nil
}

// ---------- SDF Filter (23): flags (bit 1 FD) | spare | length 2 bytes | Flow Description ----------
//
//	"permit out ip from 1.1.1.1/32 to assigned"

func ParseSDF(v []byte) string {
	if len(v) < 4 || v[0]&0x01 == 0 {
		return ""
	}
	l := int(binary.BigEndian.Uint16(v[2:4]))
	if 4+l > len(v) {
		return ""
	}
	return string(v[4 : 4+l])
}

// NetworkInstanceString decodes Network Instance (22). free5GC writes the DNN in DNS label
// format (08 'internet'); plain text is also accepted.
func NetworkInstanceString(v []byte) string {
	if len(v) > 0 && int(v[0]) < len(v) && v[0] < 0x20 {
		var parts []string
		for i := 0; i < len(v); {
			l := int(v[i])
			if i+1+l > len(v) {
				break
			}
			parts = append(parts, string(v[i+1:i+1+l]))
			i += 1 + l
		}
		return strings.Join(parts, ".")
	}
	return string(v)
}
