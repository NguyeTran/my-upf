// Package session: the per-session rule tables a UPF executes (TS 29.244 §5.2).
//
//	packet ─► match a PDR (Packet Detection Rule): Source Interface + TEID or UE IP + SDF filter;
//	          several PDRs match → the LOWEST Precedence value wins
//	             ├─► FAR (Forwarding Action Rule): FORW / DROP, towards Access (gNB) or Core (N6),
//	             │                                 Outer Header Creation = gNB IP + TEID for downlink
//	             └─► QER (QoS Enforcement Rule): here only used to get the QFI for downlink GTP-U
//	URRs (usage reporting for charging) are accepted and ignored.
package session

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync/atomic"

	"myupf/internal/pfcp"
)

// Source / Destination Interface values (TS 29.244 §8.2.2, §8.2.24)
const (
	IfAccess = 0 // towards the gNB (N3)
	IfCore   = 1 // towards the data network (N6)
)

// Apply Action flags (TS 29.244 §8.2.26)
const (
	ActDrop = 0x01
	ActForw = 0x02
	ActBuff = 0x04
)

type PDR struct {
	ID           uint16
	Precedence   uint32
	Src          uint8      // Source Interface: Access = uplink PDR, Core = downlink PDR
	TEID         uint32     // uplink: the TEID the gNB puts in GTP-U (allocated by the SMF)
	UEIP         net.IP     // the UE address
	SDF          string     // e.g. "permit out ip from 1.1.1.1/32 to assigned"
	Remote       *net.IPNet // the "from X" part of the SDF filter; nil = any
	RemoveHeader bool       // Outer Header Removal: strip GTP-U/UDP/IP before applying the FAR
	FARID        uint32
	QERIDs       []uint32
}

// Tunnel: one GTP-U endpoint (where to send, which TEID to write).
type Tunnel struct {
	TEID uint32
	IP   net.IP
}

type FAR struct {
	ID     uint32
	Action uint8
	Dst    uint8   // Destination Interface
	OHC    *Tunnel // Outer Header Creation: nil until the SMF learns the gNB endpoint
}

type QER struct {
	ID  uint32
	QFI uint8
}

type Session struct {
	LocalSEID  uint64 // allocated by this UPF, sent to the SMF in our F-SEID
	RemoteSEID uint64 // allocated by the SMF, written in the header of every message we send back
	PDRs       map[uint16]*PDR
	FARs       map[uint32]*FAR
	QERs       map[uint32]*QER

	// statistics, updated by the data plane goroutines
	ULPkts, ULBytes, DLPkts, DLBytes, Drops atomic.Uint64
}

func newSession(local, remote uint64) *Session {
	return &Session{LocalSEID: local, RemoteSEID: remote,
		PDRs: map[uint16]*PDR{}, FARs: map[uint32]*FAR{}, QERs: map[uint32]*QER{}}
}

// ---------- decoding rules from IEs ----------

func idOf(ies []pfcp.IE, t uint16) uint32 {
	if ie := pfcp.Find(ies, t); ie != nil {
		return pfcp.Uint(ie.Value)
	}
	return 0
}

// ApplyPDR handles Create PDR (new rule) and Update PDR (only the fields present are changed).
func (se *Session) ApplyPDR(ie pfcp.IE) {
	kids := ie.Children()
	id := uint16(idOf(kids, pfcp.IEPDRID))
	p, ok := se.PDRs[id]
	if !ok {
		p = &PDR{ID: id}
		se.PDRs[id] = p
	}
	for _, k := range kids {
		switch k.Type {
		case pfcp.IEPrecedence:
			p.Precedence = pfcp.Uint(k.Value)
		case pfcp.IEFARID:
			p.FARID = pfcp.Uint(k.Value)
		case pfcp.IEQERID:
			if q := pfcp.Uint(k.Value); !contains(p.QERIDs, q) {
				p.QERIDs = append(p.QERIDs, q)
			}
		case pfcp.IEOuterHeaderRemoval:
			p.RemoveHeader = true
		case pfcp.IEPDI:
			p.applyPDI(k.Children())
		}
	}
}

// applyPDI: Packet Detection Information = the matching conditions.
func (p *PDR) applyPDI(pdi []pfcp.IE) {
	for _, d := range pdi {
		switch d.Type {
		case pfcp.IESourceInterface:
			p.Src = uint8(pfcp.Uint(d.Value))
		case pfcp.IEFTEID:
			if teid, _, ch, err := pfcp.ParseFTEID(d.Value); err == nil && !ch {
				p.TEID = teid
			}
		case pfcp.IEUEIPAddress:
			if ip, _, err := pfcp.ParseUEIP(d.Value); err == nil {
				p.UEIP = ip
			}
		case pfcp.IESDFFilter:
			p.SDF = pfcp.ParseSDF(d.Value)
			p.Remote = parseSDF(p.SDF)
		}
	}
}

// ApplyFAR handles Create FAR and Update FAR. Returns true when the downlink target changed.
func (se *Session) ApplyFAR(ie pfcp.IE) bool {
	kids := ie.Children()
	id := idOf(kids, pfcp.IEFARID)
	f, ok := se.FARs[id]
	if !ok {
		f = &FAR{ID: id}
		se.FARs[id] = f
	}
	changed := false
	for _, k := range kids {
		switch k.Type {
		case pfcp.IEApplyAction:
			if len(k.Value) > 0 {
				f.Action = k.Value[0]
			}
		case pfcp.IEForwardingParameters, pfcp.IEUpdateForwardingParam:
			for _, fp := range k.Children() {
				switch fp.Type {
				case pfcp.IEDestinationInterface:
					f.Dst = uint8(pfcp.Uint(fp.Value))
				case pfcp.IEOuterHeaderCreation:
					if teid, ip, err := pfcp.ParseOHC(fp.Value); err == nil {
						f.OHC = &Tunnel{TEID: teid, IP: ip}
						changed = true
					} else {
						fmt.Println("[N4 ]   ✗", err)
					}
				}
			}
		}
	}
	return changed
}

// ApplyQER handles Create QER and Update QER: only the QFI is kept.
func (se *Session) ApplyQER(ie pfcp.IE) {
	kids := ie.Children()
	id := idOf(kids, pfcp.IEQERID)
	q, ok := se.QERs[id]
	if !ok {
		q = &QER{ID: id}
		se.QERs[id] = q
	}
	if v := pfcp.Find(kids, pfcp.IEQFI); v != nil {
		q.QFI = uint8(pfcp.Uint(v.Value))
	}
}

// Remove handles Remove PDR / FAR / QER: the grouped IE only carries the rule ID.
func (se *Session) Remove(ie pfcp.IE) {
	kids := ie.Children()
	switch ie.Type {
	case pfcp.IERemovePDR:
		delete(se.PDRs, uint16(idOf(kids, pfcp.IEPDRID)))
	case pfcp.IERemoveFAR:
		delete(se.FARs, idOf(kids, pfcp.IEFARID))
	case pfcp.IERemoveQER:
		delete(se.QERs, idOf(kids, pfcp.IEQERID))
	}
}

// parseSDF: "permit out ip from 1.1.1.1/32 to assigned" → 1.1.1.1/32; "from any" → nil (any address).
// Only the simple form free5GC generates is supported (protocol ip, no ports).
func parseSDF(s string) *net.IPNet {
	f := strings.Fields(s)
	for i := 0; i+1 < len(f); i++ {
		if f[i] != "from" {
			continue
		}
		x := f[i+1]
		if x == "any" {
			return nil
		}
		if !strings.Contains(x, "/") {
			x += "/32"
		}
		if _, n, err := net.ParseCIDR(x); err == nil {
			return n
		}
	}
	return nil
}

func contains(a []uint32, x uint32) bool {
	for _, v := range a {
		if v == x {
			return true
		}
	}
	return false
}

// ---------- helpers for lookups and logging ----------

// SortedPDRs: PDRs in ascending Precedence (= the order in which they are tried).
func (se *Session) SortedPDRs() []*PDR {
	l := make([]*PDR, 0, len(se.PDRs))
	for _, p := range se.PDRs {
		l = append(l, p)
	}
	sort.Slice(l, func(a, b int) bool { return l[a].Precedence < l[b].Precedence })
	return l
}

// QFI: the QFI written into downlink GTP-U. A free5GC PDR references the session-level QER
// (Session-AMBR, shared by all flows) and the flow QER; the flow QER is listed last.
func (se *Session) QFI(p *PDR) uint8 {
	for i := len(p.QERIDs) - 1; i >= 0; i-- {
		if q, ok := se.QERs[p.QERIDs[i]]; ok && q.QFI != 0 {
			return q.QFI
		}
	}
	return 1
}

// Describe prints the rule table of the session, one line per PDR.
func (se *Session) Describe() string {
	var b strings.Builder
	for _, p := range se.SortedPDRs() {
		dir, key := "UL", fmt.Sprintf("TEID 0x%08X", p.TEID)
		if p.Src == IfCore {
			dir, key = "DL", "UE IP "+p.UEIP.String()
		}
		to := "?"
		if f := se.FARs[p.FARID]; f != nil {
			switch {
			case f.Action&ActDrop != 0:
				to = "DROP"
			case f.Dst == IfCore:
				to = "N6 (Internet)"
			case f.OHC != nil:
				to = fmt.Sprintf("gNB %s TEID 0x%08X", f.OHC.IP, f.OHC.TEID)
			default:
				to = "gNB (endpoint not known yet)"
			}
		}
		fmt.Fprintf(&b, "\n        PDR %d [%s prec %d] %s, SDF %q → FAR %d → %s, QFI %d",
			p.ID, dir, p.Precedence, key, p.SDF, p.FARID, to, se.QFI(p))
	}
	return b.String()
}
