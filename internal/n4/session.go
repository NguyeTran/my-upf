package n4

import (
	"fmt"

	"myupf/internal/pfcp"
)

// sessionResponse builds a session response: header SEID = the SMF's SEID, body starts with Cause.
func sessionResponse(t uint8, remoteSEID uint64, seq uint32, cause uint8, more ...[]byte) []byte {
	body := pfcp.NewCause(cause)
	for _, m := range more {
		body = append(body, m...)
	}
	return pfcp.Header{Type: t, HasSEID: true, SEID: remoteSEID, Seq: seq}.Marshal(body)
}

// establishment: a UE got a PDU Session → install its rules (TS 29.244 §7.5.2).
//
//	Request : header SEID = 0 (we have no SEID yet), Node ID, F-SEID (SMF),
//	          Create PDR ×n, Create FAR ×n, Create QER ×n, Create URR ×n
//	Response: header SEID = SMF's SEID, Node ID, Cause 1, F-SEID (OUR SEID + our N4 IP)
func (s *Server) establishment(h pfcp.Header, ies []pfcp.IE) []byte {
	fs := pfcp.Find(ies, pfcp.IEFSEID)
	if fs == nil {
		fmt.Println("[N4 ]   ✗ no F-SEID")
		return sessionResponse(pfcp.MsgSessionEstResp, 0, h.Seq, pfcp.CauseRejected)
	}
	remote, smfIP, _ := pfcp.ParseFSEID(fs.Value)
	se := s.store.Create(remote)

	counts := map[string]int{}
	s.store.Modify(func() {
		for _, ie := range ies {
			switch ie.Type {
			case pfcp.IECreatePDR:
				se.ApplyPDR(ie)
				counts["PDR"]++
			case pfcp.IECreateFAR:
				se.ApplyFAR(ie)
				counts["FAR"]++
			case pfcp.IECreateQER:
				se.ApplyQER(ie)
				counts["QER"]++
			case pfcp.IECreateURR:
				counts["URR (ignored)"]++
			}
		}
	})
	fmt.Printf("[N4 ]   ✅ session created: our SEID 0x%X, SMF SEID 0x%X @ %s, %v%s\n",
		se.LocalSEID, remote, smfIP, counts, se.Describe())

	return sessionResponse(pfcp.MsgSessionEstResp, remote, h.Seq, pfcp.CauseAccepted,
		pfcp.NewNodeID(s.nodeID), pfcp.NewFSEID(se.LocalSEID, s.nodeID))
}

// modification: the SMF changes the rules (TS 29.244 §7.5.4). The usual case right after
// establishment: Update FAR with Outer Header Creation = the gNB's IP + DL TEID, so that
// downlink finally has a destination.
func (s *Server) modification(h pfcp.Header, ies []pfcp.IE) []byte {
	se := s.store.Get(h.SEID)
	if se == nil {
		fmt.Printf("[N4 ]   ✗ unknown SEID 0x%X\n", h.SEID)
		return sessionResponse(pfcp.MsgSessionModResp, 0, h.Seq, pfcp.CauseSessionNotFound)
	}
	var changes []string
	s.store.Modify(func() {
		for _, ie := range ies {
			switch ie.Type {
			case pfcp.IECreatePDR, pfcp.IEUpdatePDR:
				se.ApplyPDR(ie)
				changes = append(changes, "PDR")
			case pfcp.IECreateFAR, pfcp.IEUpdateFAR:
				if se.ApplyFAR(ie) {
					changes = append(changes, "FAR (new downlink endpoint)")
				} else {
					changes = append(changes, "FAR")
				}
			case pfcp.IECreateQER, pfcp.IEUpdateQER:
				se.ApplyQER(ie)
				changes = append(changes, "QER")
			case pfcp.IERemovePDR, pfcp.IERemoveFAR, pfcp.IERemoveQER:
				se.Remove(ie)
				changes = append(changes, "remove")
			case pfcp.IECreateURR, pfcp.IEUpdateURR, pfcp.IERemoveURR:
				changes = append(changes, "URR (ignored)")
			}
		}
	})
	fmt.Printf("[N4 ]   ✅ session 0x%X modified: %v%s\n", se.LocalSEID, changes, se.Describe())
	return sessionResponse(pfcp.MsgSessionModResp, se.RemoteSEID, h.Seq, pfcp.CauseAccepted)
}

// deletion: the PDU Session is released → drop every rule (TS 29.244 §7.5.6).
func (s *Server) deletion(h pfcp.Header) []byte {
	se := s.store.Delete(h.SEID)
	if se == nil {
		fmt.Printf("[N4 ]   ✗ unknown SEID 0x%X\n", h.SEID)
		return sessionResponse(pfcp.MsgSessionDelResp, 0, h.Seq, pfcp.CauseSessionNotFound)
	}
	fmt.Printf("[N4 ]   ✅ session 0x%X deleted. Uplink %d packets / %d bytes, downlink %d packets / %d bytes, dropped %d\n",
		se.LocalSEID, se.ULPkts.Load(), se.ULBytes.Load(), se.DLPkts.Load(), se.DLBytes.Load(), se.Drops.Load())
	return sessionResponse(pfcp.MsgSessionDelResp, se.RemoteSEID, h.Seq, pfcp.CauseAccepted)
}
