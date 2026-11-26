package main

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Session states mirror kmod/uapi.h.
const (
	_ = iota // alive
	stateRotate
	stateLimit
	stateDead
)

// Commands and attributes mirror kmod/uapi.h (attribute 1 is the 64-bit padding).
const (
	cmdSessionNew = 1 + iota
	cmdSessionDel
	cmdDevSet
	cmdDevGet
)

const (
	attrIfindex = 2 + iota
	attrFD
	attrTx
	attrRx
	attrRemote
	attrSessionID
	attrTxSession
	_ // KT_A_SESSION: nested, one per session
	attrTxPackets
	attrRxPackets
	attrRxLost
	attrState
	attrError
)

type sessionStats struct {
	id                           uint32
	txPackets, rxPackets, rxLost uint64
	state                        uint8
	err                          error // why a stateDead session died
}

// kernel talks to the kerntun genetlink family. Its methods are safe for
// concurrent use.
type kernel struct {
	conn   *genetlink.Conn
	family genetlink.Family
}

// openKernel connects from the calling thread's network namespace, which is
// where the kt devices' ifindexes are resolved.
func openKernel() (*kernel, error) {
	conn, err := genetlink.Dial(nil)
	if err != nil {
		return nil, err
	}
	family, err := conn.GetFamily("kerntun")
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &kernel{conn, family}, nil
}

// exec sends a command. Commands without a reply message are acknowledged instead.
func (k *kernel) exec(cmd uint8, flags netlink.HeaderFlags, ae *netlink.AttributeEncoder) ([]byte, error) {
	data, err := ae.Encode()
	if err != nil {
		return nil, err
	}
	msgs, err := k.conn.Execute(genetlink.Message{
		Header: genetlink.Header{Command: cmd, Version: k.family.Version},
		Data:   data,
	}, k.family.ID, netlink.Request|flags)
	if err != nil {
		return nil, err
	}
	return msgs[0].Data, nil
}

// sessionNew hands the socket fd and keys to the kernel. remote is used by UDP
// sessions only.
func (k *kernel) sessionNew(ifindex, fd int, keys *sessionKeys, remote netip.AddrPort) (uint32, error) {
	ae := netlink.NewAttributeEncoder()
	ae.Uint32(attrIfindex, uint32(ifindex))
	ae.Uint32(attrFD, uint32(fd))
	ae.Bytes(attrTx, keys.tx[:])
	ae.Bytes(attrRx, keys.rx[:])
	ae.Bytes(attrRemote, sockaddr(remote))
	data, err := k.exec(cmdSessionNew, 0, ae)
	if err != nil {
		return 0, err
	}
	ad, err := netlink.NewAttributeDecoder(data)
	if err != nil {
		return 0, err
	}
	ad.Next()
	return ad.Uint32(), ad.Err()
}

func (k *kernel) sessionDel(ifindex int, id uint32) error {
	ae := netlink.NewAttributeEncoder()
	ae.Uint32(attrIfindex, uint32(ifindex))
	ae.Uint32(attrSessionID, id)
	_, err := k.exec(cmdSessionDel, netlink.Acknowledge, ae)
	return err
}

// devSet selects the session the device sends on; the device stops following then.
func (k *kernel) devSet(ifindex int, txSession uint32) error {
	ae := netlink.NewAttributeEncoder()
	ae.Uint32(attrIfindex, uint32(ifindex))
	ae.Uint32(attrTxSession, txSession)
	_, err := k.exec(cmdDevSet, netlink.Acknowledge, ae)
	return err
}

func (k *kernel) devGet(ifindex int) ([]sessionStats, error) {
	ae := netlink.NewAttributeEncoder()
	ae.Uint32(attrIfindex, uint32(ifindex))
	data, err := k.exec(cmdDevGet, 0, ae)
	if err != nil {
		return nil, err
	}
	ad, err := netlink.NewAttributeDecoder(data)
	if err != nil {
		return nil, err
	}
	var sessions []sessionStats
	for ad.Next() {
		ad.Nested(func(nad *netlink.AttributeDecoder) error {
			var s sessionStats
			for nad.Next() {
				switch nad.Type() {
				case attrSessionID:
					s.id = nad.Uint32()
				case attrTxPackets:
					s.txPackets = nad.Uint64()
				case attrRxPackets:
					s.rxPackets = nad.Uint64()
				case attrRxLost:
					s.rxLost = nad.Uint64()
				case attrState:
					s.state = nad.Uint8()
				case attrError:
					s.err = syscall.Errno(nad.Uint32())
				}
			}
			sessions = append(sessions, s)
			return nil
		})
	}
	return sessions, ad.Err()
}

// sockaddr encodes a struct sockaddr_in; the zero AddrPort gives the zero address.
func sockaddr(a netip.AddrPort) []byte {
	b := make([]byte, 16)
	binary.NativeEndian.PutUint16(b, syscall.AF_INET)
	binary.BigEndian.PutUint16(b[2:], a.Port())
	copy(b[4:], a.Addr().AsSlice())
	return b
}

// withFD runs f while c's file descriptor is guaranteed to stay open.
func withFD(c syscall.Conn, install func(fd int) (uint32, error)) (uint32, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var id uint32
	if controlErr := rc.Control(func(fd uintptr) { id, err = install(int(fd)) }); controlErr != nil {
		return 0, controlErr
	}
	return id, err
}

func (k *kernel) installUDP(ifindex int, conn *net.UDPConn, keys *sessionKeys, remote netip.AddrPort) (uint32, error) {
	return withFD(conn, func(fd int) (uint32, error) {
		return k.sessionNew(ifindex, fd, keys, remote)
	})
}

// installTCP sets the DESIGN 4.3 socket options on conn, for sending at tx and
// receiving at rx Mbit/s, and hands it to the kernel. The caller closes conn
// afterwards; the kernel keeps its own reference.
func (k *kernel) installTCP(ifindex int, conn *net.TCPConn, keys *sessionKeys, tx, rx int) (uint32, error) {
	tx, rx = tx*125000, rx*125000 // bytes per second
	return withFD(conn, func(fd int) (uint32, error) {
		for _, o := range []struct{ level, opt, val int }{
			{unix.SOL_SOCKET, unix.SO_MAX_PACING_RATE, tx * 105 / 100}, // above cake's rate: the queue stays in cake
			{unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, tx * 2 * 300 / 1000},
			{unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, rx * 2 * 300 / 1000},
			{unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, 128 << 10},
			{unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(15 * time.Second / time.Millisecond)},
			{unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1},
			{unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, 20 + rand.IntN(21)},
			{unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, 5},
			{unix.IPPROTO_TCP, unix.TCP_KEEPCNT, 3},
		} {
			if err := unix.SetsockoptInt(fd, o.level, o.opt, o.val); err != nil {
				return 0, fmt.Errorf("setsockopt %d/%d: %w", o.level, o.opt, err)
			}
		}
		if err := unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, "kerntun"); err != nil {
			return 0, fmt.Errorf("TCP_CONGESTION: %w", err)
		}
		return k.sessionNew(ifindex, fd, keys, netip.AddrPort{})
	})
}
