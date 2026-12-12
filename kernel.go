package main

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Must match kmod/uapi.h.
const kernelVersion = 3

const (
	cmdSessionNew = 1 + iota
	cmdSessionDel
	cmdDevSet
	cmdDevGet
)

const (
	attrIfname = 1 + iota
	attrFD
	attrTx
	attrRx
	attrRemote
	attrSessionID
)

type sessionStats struct {
	ID, TX, RX, Next, Errno, Limit uint32
	PeerRX, PeerNext, Missed       uint32
}

// kernel talks to the kerntun genetlink family. Its methods are safe for
// concurrent use.
type kernel struct {
	conn   *genetlink.Conn
	family uint16
}

func openKernel() (*kernel, error) {
	conn, err := genetlink.Dial(nil)
	if err != nil {
		return nil, err
	}
	family, err := conn.GetFamily("kerntun")
	if err == nil && family.Version != kernelVersion {
		err = fmt.Errorf("kerntun kernel API v%d, need v%d: reload the matching module", family.Version, kernelVersion)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &kernel{conn, family.ID}, nil
}

func (k *kernel) exec(cmd uint8, flags netlink.HeaderFlags, ae *netlink.AttributeEncoder) (*netlink.AttributeDecoder, error) {
	data, err := ae.Encode()
	if err != nil {
		return nil, err
	}
	msgs, err := k.conn.Execute(genetlink.Message{
		Header: genetlink.Header{Command: cmd, Version: kernelVersion},
		Data:   data,
	}, k.family, netlink.Request|flags)
	if err != nil || flags == netlink.Acknowledge {
		return nil, err
	}
	return netlink.NewAttributeDecoder(msgs[0].Data)
}

// sessionNew hands the socket fd and keys to the kernel. remote is used by UDP
// sessions only.
func (k *kernel) sessionNew(dev string, fd int, keys *sessionKeys, remote netip.AddrPort) (uint32, error) {
	ae := netlink.NewAttributeEncoder()
	ae.String(attrIfname, dev)
	ae.Uint32(attrFD, uint32(fd))
	ae.Bytes(attrTx, keys.tx[:])
	ae.Bytes(attrRx, keys.rx[:])
	if remote.IsValid() {
		ip := remote.Addr().As4()
		ae.Uint64(attrRemote, uint64(binary.BigEndian.Uint32(ip[:]))<<16|uint64(remote.Port()))
	}
	ad, err := k.exec(cmdSessionNew, 0, ae)
	if err != nil {
		return 0, err
	}
	ad.Next()
	return ad.Uint32(), ad.Err()
}

func (k *kernel) sessionDel(dev string, id uint32) error {
	return k.set(dev, cmdSessionDel, attrSessionID, id)
}

func (k *kernel) set(dev string, cmd uint8, attr uint16, value uint32) error {
	ae := netlink.NewAttributeEncoder()
	ae.String(attrIfname, dev)
	ae.Uint32(attr, value)
	_, err := k.exec(cmd, netlink.Acknowledge, ae)
	return err
}

func (k *kernel) watch(dev string) (*os.File, error) {
	fd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), dev)
	if err := k.set(dev, cmdDevSet, attrFD, uint32(fd)); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (k *kernel) devGet(dev string) ([]sessionStats, error) {
	ae := netlink.NewAttributeEncoder()
	ae.String(attrIfname, dev)
	ad, err := k.exec(cmdDevGet, 0, ae)
	if err != nil {
		return nil, err
	}
	sessions := make([]sessionStats, ad.Len())
	for i := 0; ad.Next(); i++ {
		ad.Do(func(b []byte) error {
			_, err := binary.Decode(b, binary.NativeEndian, &sessions[i])
			return err
		})
	}
	return sessions, ad.Err()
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

func (k *kernel) installUDP(dev string, conn *net.UDPConn, keys *sessionKeys, remote netip.AddrPort) (uint32, error) {
	return withFD(conn, func(fd int) (uint32, error) {
		return k.sessionNew(dev, fd, keys, remote)
	})
}

// Leave congestion control to Linux. CAKE shapes the device, not individual flows.
func (k *kernel) installTCP(dev string, conn *net.TCPConn, keys *sessionKeys, tx, rx int) (uint32, error) {
	tx, rx = tx*125000, rx*125000 // bytes per second
	return withFD(conn, func(fd int) (uint32, error) {
		for _, o := range []struct{ level, opt, val int }{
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
		return k.sessionNew(dev, fd, keys, netip.AddrPort{})
	})
}
