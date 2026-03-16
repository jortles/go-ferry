package server

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
)

// ICMPServer receives ICMP echo requests carrying ferry frames.
// Requires root or cap_net_raw (sudo or setcap cap_net_raw+ep ferry-srv).
//
// Frame layout inside ICMP echo payload:
//   [1-byte msg_type][payload]
//
// Msg types mirror the client:
//   0x01 put-init  payload=filename
//   0x02 put-data  payload=[4-byte seq][data]
//   0x03 put-done  payload=filename
//   0x04 get-req   payload=filename
//   0x06 get-next  payload=[4-byte chunk_idx]
//   0x07 list-req  payload=empty
//   reply: 0x09=OK / 0x0A=ERR
type ICMPServer struct {
	stage    *Stage
	mu       sync.Mutex
	sessions map[string]*icmpUpSession // keyed by src IP
	getCache map[string][]byte         // keyed by src IP
}

type icmpUpSession struct {
	name   string
	f      *os.File
	expect uint32
}

func NewICMPServer(stage *Stage) *ICMPServer {
	return &ICMPServer{
		stage:    stage,
		sessions: make(map[string]*icmpUpSession),
		getCache: make(map[string][]byte),
	}
}

func (s *ICMPServer) ListenAndServe() error {
	conn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return fmt.Errorf("ICMP listener (needs root/cap_net_raw): %w", err)
	}
	fmt.Println("  [ICMP] listening for echo requests")
	buf := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go s.handlePacket(conn, addr, pkt)
	}
}

func (s *ICMPServer) handlePacket(conn net.PacketConn, src net.Addr, pkt []byte) {
	// pkt is raw ICMP (no IP header when using ip4:icmp on Linux)
	// ICMP echo request: type=8 code=0
	if len(pkt) < 8 || pkt[0] != 8 {
		return
	}
	id := binary.BigEndian.Uint16(pkt[4:])
	seq := binary.BigEndian.Uint16(pkt[6:])
	data := pkt[8:]
	if len(data) < 1 {
		return
	}

	srcIP := strings.Split(src.String(), ":")[0]
	reply := s.dispatch(srcIP, data)

	// Build ICMP echo reply (type=0)
	replyPkt := buildICMPReply(id, seq, reply)
	conn.WriteTo(replyPkt, src)
}

func (s *ICMPServer) dispatch(srcIP string, data []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()

	msgType := data[0]
	payload := data[1:]

	switch msgType {
	case 0x01: // put-init
		name := string(payload)
		if prev, ok := s.sessions[srcIP]; ok {
			prev.f.Close()
		}
		f, err := s.stage.StoreDirect(name)
		if err != nil {
			return append([]byte{0x0A}, []byte(err.Error())...)
		}
		s.sessions[srcIP] = &icmpUpSession{name: name, f: f, expect: 0}
		return []byte{0x09}

	case 0x02: // put-data
		sess, ok := s.sessions[srcIP]
		if !ok {
			return append([]byte{0x0A}, []byte("no session")...)
		}
		if len(payload) < 4 {
			return append([]byte{0x0A}, []byte("short payload")...)
		}
		seq := binary.BigEndian.Uint32(payload[:4])
		if seq != sess.expect {
			return append([]byte{0x0A}, []byte(fmt.Sprintf("seq mismatch %d/%d", sess.expect, seq))...)
		}
		sess.f.Write(payload[4:])
		sess.expect++
		return []byte{0x09}

	case 0x03: // put-done
		sess, ok := s.sessions[srcIP]
		if !ok {
			return append([]byte{0x0A}, []byte("no session")...)
		}
		sess.f.Close()
		fmt.Printf("  [ICMP] stored %s\n", sess.name)
		delete(s.sessions, srcIP)
		return []byte{0x09}

	case 0x04: // get-req
		name := string(payload)
		fileData, err := s.stage.ReadAll(name)
		if err != nil {
			return append([]byte{0x0A}, []byte(err.Error())...)
		}
		const chunkSize = 1392 // icmpMaxPayload - 8 byte header
		s.getCache[srcIP] = fileData
		total := (len(fileData) + chunkSize - 1) / chunkSize
		first := fileData
		if len(first) > chunkSize {
			first = fileData[:chunkSize]
		}
		resp := make([]byte, 1+4+len(first))
		resp[0] = 0x05
		binary.BigEndian.PutUint32(resp[1:], uint32(total))
		copy(resp[5:], first)
		return resp

	case 0x06: // get-next
		if len(payload) < 4 {
			return append([]byte{0x0A}, []byte("short")...)
		}
		idx := int(binary.BigEndian.Uint32(payload[:4]))
		fileData, ok := s.getCache[srcIP]
		if !ok {
			return append([]byte{0x0A}, []byte("no cache")...)
		}
		const chunkSize = 1392
		start := idx * chunkSize
		if start >= len(fileData) {
			return []byte{0x05}
		}
		end := start + chunkSize
		if end > len(fileData) {
			end = len(fileData)
		}
		return append([]byte{0x05}, fileData[start:end]...)

	case 0x07: // list-req
		names, err := s.stage.List()
		if err != nil {
			return append([]byte{0x0A}, []byte(err.Error())...)
		}
		return append([]byte{0x08}, []byte(strings.Join(names, "\n"))...)

	default:
		return append([]byte{0x0A}, []byte("unknown op")...)
	}
}

func buildICMPReply(id, seq uint16, payload []byte) []byte {
	pkt := make([]byte, 8+len(payload))
	pkt[0] = 0 // echo reply
	pkt[1] = 0
	pkt[2], pkt[3] = 0, 0 // checksum placeholder
	pkt[4], pkt[5] = byte(id>>8), byte(id)
	pkt[6], pkt[7] = byte(seq>>8), byte(seq)
	copy(pkt[8:], payload)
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
