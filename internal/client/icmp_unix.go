//go:build !windows

// ICMP transport client — non-Windows implementation using raw IP sockets.
// Requires root or cap_net_raw. Used when testing the agent on Linux.
package client

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const icmpMaxPayload = 1400

// ICMPClient sends raw ICMP echo requests carrying ferry frames.
type ICMPClient struct {
	serverIP string
}

func NewICMPClient(serverIP string) (*ICMPClient, error) {
	return &ICMPClient{serverIP: serverIP}, nil
}

func (c *ICMPClient) Close() error { return nil }

func (c *ICMPClient) icmpSend(data []byte) ([]byte, error) {
	conn, err := net.Dial("ip4:icmp", c.serverIP)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	pkt := buildICMPEcho(data)
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	// Skip 20-byte IP header + 8-byte ICMP header
	if n < 28 {
		return nil, fmt.Errorf("short icmp reply")
	}
	return buf[28:n], nil
}

func buildICMPEcho(data []byte) []byte {
	pkt := make([]byte, 8+len(data))
	pkt[0] = 8 // type: echo request
	pkt[1] = 0 // code
	// id=1, seq=1
	pkt[4], pkt[5] = 0, 1
	pkt[6], pkt[7] = 0, 1
	copy(pkt[8:], data)
	cs := icmpChecksum(pkt)
	pkt[2], pkt[3] = byte(cs>>8), byte(cs)
	return pkt
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 != 0 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func (c *ICMPClient) msgSend(msgType byte, payload []byte) (byte, []byte, error) {
	frame := append([]byte{msgType}, payload...)
	resp, err := c.icmpSend(frame)
	if err != nil {
		return 0, nil, err
	}
	if len(resp) < 1 {
		return 0, nil, fmt.Errorf("empty reply")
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

	rtype, rpayload, err := c.msgSend(0x01, []byte(remoteName))
	if err != nil {
		return err
	}
	if rtype == 0x0A {
		return fmt.Errorf("server: %s", rpayload)
	}

	buf := make([]byte, icmpMaxPayload-5)
	seqBuf := make([]byte, 4)
	for seq := uint32(0); ; seq++ {
		n, readErr := f.Read(buf)
		if n > 0 {
			binary.BigEndian.PutUint32(seqBuf, seq)
			rtype, rpayload, err = c.msgSend(0x02, append(seqBuf, buf[:n]...))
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

	rtype, rpayload, err := c.msgSend(0x04, []byte(remoteName))
	if err != nil {
		return err
	}
	if rtype == 0x0A {
		return fmt.Errorf("server: %s", rpayload)
	}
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
