package server

import (
	"fmt"
	"net"
	"strings"

	"go-ferry/internal/proto"
)

type TCPServer struct {
	Addr  string
	stage *Stage
}

func NewTCPServer(addr string, stage *Stage) *TCPServer {
	return &TCPServer{Addr: addr, stage: stage}
}

func (s *TCPServer) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	fmt.Printf("  [TCP] listening on %s\n", s.Addr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go s.handle(conn)
	}
}

func (s *TCPServer) handle(conn net.Conn) {
	defer conn.Close()
	t, payload, err := proto.ReadFrame(conn)
	if err != nil {
		return
	}
	switch t {
	case proto.TypePutReq:
		s.handlePut(conn, string(payload))
	case proto.TypeGetReq:
		s.handleGet(conn, string(payload))
	case proto.TypeListReq:
		s.handleList(conn)
	default:
		proto.WriteFrame(conn, proto.TypeError, []byte("unknown command"))
	}
}

func (s *TCPServer) handlePut(conn net.Conn, name string) {
	f, err := s.stage.StoreDirect(name)
	if err != nil {
		proto.WriteFrame(conn, proto.TypeError, []byte(err.Error()))
		return
	}
	defer f.Close()

	var total int64
	for {
		t, payload, err := proto.ReadFrame(conn)
		if err != nil {
			return
		}
		switch t {
		case proto.TypePutData:
			n, _ := f.Write(payload)
			total += int64(n)
		case proto.TypePutDone:
			fmt.Printf("  [TCP] stored %s (%d bytes)\n", name, total)
			proto.WriteFrame(conn, proto.TypeACK, nil)
			return
		default:
			proto.WriteFrame(conn, proto.TypeError, []byte("unexpected frame"))
			return
		}
	}
}

func (s *TCPServer) handleGet(conn net.Conn, name string) {
	data, err := s.stage.ReadAll(name)
	if err != nil {
		proto.WriteFrame(conn, proto.TypeError, []byte(err.Error()))
		return
	}
	// Send in chunks
	for off := 0; off < len(data); off += proto.ChunkSize {
		end := off + proto.ChunkSize
		if end > len(data) {
			end = len(data)
		}
		if err := proto.WriteFrame(conn, proto.TypeGetData, data[off:end]); err != nil {
			return
		}
	}
	proto.WriteFrame(conn, proto.TypeGetDone, nil)
}

func (s *TCPServer) handleList(conn net.Conn) {
	names, err := s.stage.List()
	if err != nil {
		proto.WriteFrame(conn, proto.TypeError, []byte(err.Error()))
		return
	}
	payload := []byte(strings.Join(names, "\n"))
	proto.WriteFrame(conn, proto.TypeListData, payload)
}

