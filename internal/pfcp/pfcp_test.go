package pfcp

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestHeaderNode(t *testing.T) {
	// Heartbeat Request: 20 01 00 0C | 00 00 01 00 | 00 60 00 04 xx xx xx xx
	msg := Header{Type: MsgHeartbeatReq, Seq: 1}.Marshal(NewRecoveryTimeStamp(time.Unix(0, 0)))
	want := []byte{0x20, 0x01, 0x00, 0x0C, 0x00, 0x00, 0x01, 0x00, 0x00, 0x60, 0x00, 0x04, 0x83, 0xAA, 0x7E, 0x80}
	if !bytes.Equal(msg, want) {
		t.Fatalf("got % X\nwant % X", msg, want)
	}
	h, body, err := ParseHeader(msg)
	if err != nil || h.Type != MsgHeartbeatReq || h.HasSEID || h.Seq != 1 || len(body) != 8 {
		t.Fatalf("parse: %+v %v", h, err)
	}
}

func TestHeaderSession(t *testing.T) {
	msg := Header{Type: MsgSessionEstResp, HasSEID: true, SEID: 0x1122334455667788, Seq: 0x0A0B0C}.Marshal(NewCause(1))
	// 21 33 00 11 | SEID 8 | 0A 0B 0C 00 | 00 13 00 01 01
	if msg[0] != 0x21 || msg[3] != 0x11 || len(msg) != 21 {
		t.Fatalf("bad header % X", msg)
	}
	h, body, err := ParseHeader(msg)
	if err != nil || !h.HasSEID || h.SEID != 0x1122334455667788 || h.Seq != 0x0A0B0C {
		t.Fatalf("parse: %+v %v", h, err)
	}
	ies, err := ParseIEs(body)
	if err != nil || len(ies) != 1 || ies[0].Type != IECause || ies[0].Value[0] != 1 {
		t.Fatalf("ies: %+v %v", ies, err)
	}
}

func TestNodeID(t *testing.T) {
	ie := NewNodeID(net.ParseIP("10.200.0.1"))
	if !bytes.Equal(ie, []byte{0x00, 0x3C, 0x00, 0x05, 0x00, 0x0A, 0xC8, 0x00, 0x01}) {
		t.Fatalf("% X", ie)
	}
	ies, _ := ParseIEs(ie)
	if NodeIDString(ies[0].Value) != "10.200.0.1" {
		t.Fatal(NodeIDString(ies[0].Value))
	}
}
