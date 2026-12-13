package bbr

import (
	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/congestion"
)

// UseBBR installs the BBR congestion controller on a QUIC connection.
func UseBBR(conn *quic.Conn, profile Profile) {
	if conn == nil {
		return
	}
	conn.SetCongestionControl(NewBbrSender(
		DefaultClock{},
		seedPacketSize(conn.InitialPacketSize(), GetInitialPacketSize(conn.RemoteAddr())),
		profile,
	))
}

// seedPacketSize returns the exact initial packet size configured on the QUIC
// connection when known, falling back to an address-based default otherwise.
func seedPacketSize(quicSize, byAddr congestion.ByteCount) congestion.ByteCount {
	if quicSize > 0 {
		return quicSize
	}
	return byAddr
}
