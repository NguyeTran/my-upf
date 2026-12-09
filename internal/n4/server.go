// Package n4: the PFCP server of the UPF. It listens on UDP 8805 and answers the SMF.
package n4

import (
	"fmt"
	"net"
	"time"

	"myupf/internal/pfcp"
	"myupf/internal/session"
)

// Server: one UDP socket on the N4 address; every request from the SMF gets exactly one response.
type Server struct {
	conn   *net.UDPConn
	nodeID net.IP    // our Node ID, sent in every Association/Session response
	start  time.Time // our Recovery Time Stamp: when this UPF started
	Hex    bool      // print the raw bytes of every message (for comparing with Wireshark)

	peers map[string]time.Time // SMFs that completed Association Setup → their Recovery Time Stamp
	store *session.Store       // rule tables, shared with the data plane (Module U2)
}

// New opens UDP 8805 on addr (the N4 address the SMF is configured to use, e.g. 127.0.0.8).
func New(addr net.IP, store *session.Store) (*Server, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: addr, Port: pfcp.Port})
	if err != nil {
		return nil, fmt.Errorf("failed to open UDP %s:%d: %w", addr, pfcp.Port, err)
	}
	fmt.Printf("[N4 ] PFCP listening on %s:%d (Node ID %s)\n", addr, pfcp.Port, addr)
	return &Server{conn: conn, nodeID: addr, start: time.Now(), peers: map[string]time.Time{}, store: store}, nil
}

// Run: receive loop. Never returns unless the socket is closed.
func (s *Server) Run() {
	buf := make([]byte, 65535)
	for {
		n, peer, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		// Copy the datagram: buf is reused for the next one, and IEs we keep (IPs, TEIDs)
		// must never point into a buffer that will be overwritten.
		msg := append([]byte(nil), buf[:n]...)
		if resp := s.handle(msg, peer); resp != nil {
			if s.Hex {
				fmt.Printf("        bytes sent: % X\n", resp)
			}
			s.conn.WriteToUDP(resp, peer)
		}
	}
}

// handle decodes one request and returns the complete response message (nil = no response).
func (s *Server) handle(msg []byte, peer *net.UDPAddr) []byte {
	h, body, err := pfcp.ParseHeader(msg)
	if err != nil {
		fmt.Printf("[N4 ] ✗ from %s: %v\n", peer, err)
		return nil
	}
	ies, err := pfcp.ParseIEs(body)
	if err != nil {
		fmt.Printf("[N4 ] ✗ %s from %s: %v\n", pfcp.MsgName(h.Type), peer, err)
		return nil
	}
	if h.Type != pfcp.MsgHeartbeatReq || s.Hex { // heartbeats every 10 s: print only with -hex
		fmt.Printf("[N4 ] ← %s from %s, seq %d, %d IEs\n", pfcp.MsgName(h.Type), peer, h.Seq, len(ies))
	}
	if s.Hex {
		fmt.Printf("        bytes received: % X\n", msg)
	}

	switch h.Type {
	case pfcp.MsgHeartbeatReq:
		return s.heartbeat(h)
	case pfcp.MsgAssociationSetupReq:
		return s.associationSetup(h, ies, peer)
	case pfcp.MsgSessionEstReq: // Module U2
		return s.establishment(h, ies)
	case pfcp.MsgSessionModReq:
		return s.modification(h, ies)
	case pfcp.MsgSessionDelReq:
		return s.deletion(h)
	}
	fmt.Printf("[N4 ]   (not supported yet, no response)\n")
	return nil
}

// heartbeat: "are you alive?" → reply with our Recovery Time Stamp (TS 29.244 §7.4.2).
//
//	Response: 20 02 00 0C | seq seq seq 00 | 00 60 00 04 <recovery time stamp>
func (s *Server) heartbeat(h pfcp.Header) []byte {
	return pfcp.Header{Type: pfcp.MsgHeartbeatResp, Seq: h.Seq}.Marshal(pfcp.NewRecoveryTimeStamp(s.start))
}

// associationSetup: the SMF introduces itself; no session can be created before this (TS 29.244 §6.2.6).
//
//	Request : Node ID (SMF), Recovery Time Stamp (SMF), CP Function Features
//	Response: Node ID (UPF), Cause = 1 (Request accepted), Recovery Time Stamp (UPF)
func (s *Server) associationSetup(h pfcp.Header, ies []pfcp.IE, peer *net.UDPAddr) []byte {
	smf := "?"
	if ie := pfcp.Find(ies, pfcp.IENodeID); ie != nil {
		smf = pfcp.NodeIDString(ie.Value)
	}
	var since time.Time
	if ie := pfcp.Find(ies, pfcp.IERecoveryTimeStamp); ie != nil {
		since = pfcp.RecoveryTime(ie.Value)
	}
	if old, ok := s.peers[smf]; ok && !old.Equal(since) {
		fmt.Printf("[N4 ]   SMF %s restarted (Recovery Time Stamp changed)\n", smf)
	}
	s.peers[smf] = since
	fmt.Printf("[N4 ]   ✅ associated with SMF Node ID %s (started %s)\n", smf, since.Format("15:04:05"))

	body := pfcp.NewNodeID(s.nodeID)
	body = append(body, pfcp.NewCause(pfcp.CauseAccepted)...)
	body = append(body, pfcp.NewRecoveryTimeStamp(s.start)...)
	return pfcp.Header{Type: pfcp.MsgAssociationSetupRsp, Seq: h.Seq}.Marshal(body)
}
