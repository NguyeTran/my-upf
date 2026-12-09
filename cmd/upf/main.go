// myupf: a hand-written 5G UPF that replaces the free5GC UPF.
//
//	SMF ──N4: PFCP (UDP 8805)──► myupf      (U1–U2: control, rule tables)
//	gNB ──N3: GTP-U (UDP 2152)─► myupf ──N6: TUN──► Internet   (U3–U4: data plane)
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"myupf/internal/n4"
	"myupf/internal/session"
)

var (
	n4Addr = flag.String("n4", "127.0.0.8", "N4 (PFCP) address = the UPF addr/nodeID in smfcfg.yaml")
	hexDmp = flag.Bool("hex", false, "print the raw bytes of every PFCP message")
)

func main() {
	flag.Parse()
	fmt.Println("========== myupf ==========")

	// ===== Modules U1–U2: PFCP server (Heartbeat, Association, Session Establishment/Modification/Deletion) =====
	store := session.NewStore() // rule tables: written by N4, read by the data plane
	srv, err := n4.New(net.ParseIP(*n4Addr), store)
	if err != nil {
		log.Fatal(err)
	}
	srv.Hex = *hexDmp
	go srv.Run()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	fmt.Println("\nmyupf stopped.")
}
