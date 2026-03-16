//go:build windows

// ICMP transport client — Windows implementation.
// Uses IcmpSendEcho from iphlpapi.dll which works without elevated privileges.
// Data is embedded in the ICMP echo request payload. Each send/reply pair
// carries one message frame; multi-frame transfers iterate until complete.
package client

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	modIphlpapi      = syscall.NewLazyDLL("iphlpapi.dll")
	procIcmpCreateFile = modIphlpapi.NewProc("IcmpCreateFile")
	procIcmpSendEcho   = modIphlpapi.NewProc("IcmpSendEcho")
	procIcmpCloseHandle = modIphlpapi.NewProc("IcmpCloseHandle")
)

const icmpMaxPayload = 1400 // safe below MTU

// ICMPClient uses IcmpSendEcho for low-priv ICMP on Windows.
type ICMPClient struct {
	serverIP string
	handle   uintptr
}

func NewICMPClient(serverIP string) (*ICMPClient, error) {
	h, _, err := procIcmpCreateFile.Call()
	if h == 0 {
		return nil, fmt.Errorf("IcmpCreateFile: %w", err)
	}
	return &ICMPClient{serverIP: serverIP, handle: h}, nil
}

func (c *ICMPClient) Close() error {
	procIcmpCloseHandle.Call(c.handle)
	return nil
}

// icmpSend sends payload in an ICMP echo and returns the reply payload.
func (c *ICMPClient) icmpSend(data []byte) ([]byte, error) {
	destIP := net.ParseIP(c.serverIP).To4()
	if destIP == nil {
		return nil, fmt.Errorf("invalid server IP")
	}
	destAddr := binary.BigEndian.Uint32(destIP)

	replySize := uintptr(28 + len(data) + 8) // ICMP_ECHO_REPLY + padding
	if replySize < 128 {
		replySize = 128
	}
	replyBuf := make([]byte, replySize)

	ret, _, _ := procIcmpSendEcho.Call(
		c.handle,
		uintptr(destAddr),
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)),
		0, // RequestOptions
		uintptr(unsafe.Pointer(&replyBuf[0])),
		replySize,
		5000, // timeout ms
	)
	if ret == 0 {
		return nil, fmt.Errorf("IcmpSendEcho returned 0")
	}
	// ICMP_ECHO_REPLY layout: Status(4) + RoundTripTime(4) + DataSize(2) + Reserved(2) + Address(4) + Options(12)
	// = 28 bytes header, then data
	if len(replyBuf) < 28 {
		return nil, fmt.Errorf("reply too short")
	}
	dataSize := int(binary.LittleEndian.Uint16(replyBuf[16:]))
	if 28+dataSize > len(replyBuf) {
		dataSize = len(replyBuf) - 28
	}
	return replyBuf[28 : 28+dataSize], nil
}

// msgSend wraps a typed message: [1-byte type][payload] and exchanges it.
func (c *ICMPClient) msgSend(msgType byte, payload []byte) (byte, []byte, error) {
	frame := append([]byte{msgType}, payload...)
	resp, err := c.icmpSend(frame)
	if err != nil {
		return 0, nil, err
	}
	if len(resp) < 1 {
		return 0, nil, fmt.Errorf("empty icmp reply")
	}
	return resp[0], resp[1:], nil
}

func (c *ICMPClient) Put(localPath, remoteName string) error {
	if remoteName == "" {
		remoteName = filepath.Base(localPath)
	}
	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()

	// Init: send filename
	rtype, rpayload, err := c.msgSend(0x01, []byte(remoteName))
	if err != nil {
		return err
	}
	if rtype == 0x0A {
		return fmt.Errorf("server: %s", rpayload)
	}

	// Stream chunks
	buf := make([]byte, icmpMaxPayload-5) // leave room for header
	seqBuf := make([]byte, 4)
	for seq := uint32(0); ; seq++ {
		n, readErr := f.Read(buf)
		if n > 0 {
			binary.BigEndian.PutUint32(seqBuf, seq)
			chunk := append(seqBuf, buf[:n]...)
			rtype, rpayload, err = c.msgSend(0x02, chunk)
			if err != nil {
				return err
			}
			if rtype == 0x0A {
				return fmt.Errorf("server: %s", rpayload)
			}
		}
		if readErr != nil {
			break
		}
	}
	// Done
	rtype, rpayload, err = c.msgSend(0x03, []byte(remoteName))
	if err != nil {
		return err
	}
	if rtype == 0x0A {
		return fmt.Errorf("server: %s", rpayload)
	}
	return nil
}

func (c *ICMPClient) Get(remoteName, localDest string) error {
	if localDest == "" {
		localDest = remoteName
	}
	f, err := os.Create(localDest)
	if err != nil {
		return err
	}
	defer f.Close()

	// Request
	rtype, rpayload, err := c.msgSend(0x04, []byte(remoteName))
	if err != nil {
		return err
	}
	if rtype == 0x0A {
		return fmt.Errorf("server: %s", rpayload)
	}
	// rpayload = [4-byte total_chunks][data...]
	if len(rpayload) < 4 {
		return fmt.Errorf("bad get response")
	}
	total := int(binary.BigEndian.Uint32(rpayload[:4]))
	if _, err := f.Write(rpayload[4:]); err != nil {
		return err
	}

	seqBuf := make([]byte, 4)
	for i := 1; i < total; i++ {
		binary.BigEndian.PutUint32(seqBuf, uint32(i))
		rtype, rpayload, err = c.msgSend(0x06, seqBuf)
		if err != nil {
			return err
		}
		if rtype == 0x0A {
			return fmt.Errorf("server: %s", rpayload)
		}
		if _, err := f.Write(rpayload); err != nil {
			return err
		}
	}
	return nil
}

func (c *ICMPClient) List() ([]string, error) {
	rtype, rpayload, err := c.msgSend(0x07, nil)
	if err != nil {
		return nil, err
	}
	if rtype == 0x0A {
		return nil, fmt.Errorf("server: %s", rpayload)
	}
	if len(rpayload) == 0 {
		return nil, nil
	}
	return strings.Split(strings.TrimRight(string(rpayload), "\n"), "\n"), nil
}
