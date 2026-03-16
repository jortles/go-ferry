package client

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"go-ferry/internal/proto"
)

// TCPClient implements Mover over a raw TCP connection using binary framing.
type TCPClient struct {
	addr string
}

func NewTCPClient(addr string) *TCPClient { return &TCPClient{addr: addr} }

func (c *TCPClient) dial() (net.Conn, error) { return net.Dial("tcp", c.addr) }

func (c *TCPClient) Put(localPath, remoteName string) error {
	if remoteName == "" {
		remoteName = filepath.Base(localPath)
	}
	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()

	conn, err := c.dial()
	if err != nil {
		return err
	}
	defer conn.Close()

	// Send PUT request with filename
	if err := proto.WriteFrame(conn, proto.TypePutReq, []byte(remoteName)); err != nil {
		return err
	}
	// Stream file in chunks
	buf := make([]byte, proto.ChunkSize)
	for {
		n, readErr := f.Read(buf)
		if n > 0 {
			if err := proto.WriteFrame(conn, proto.TypePutData, buf[:n]); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if err := proto.WriteFrame(conn, proto.TypePutDone, nil); err != nil {
		return err
	}
	// Wait for ACK or error
	t, payload, err := proto.ReadFrame(conn)
	if err != nil {
		return err
	}
	if t == proto.TypeError {
		return fmt.Errorf("server error: %s", payload)
	}
	return nil
}

func (c *TCPClient) Get(remoteName, localDest string) error {
	if localDest == "" {
		localDest = remoteName
	}
	conn, err := c.dial()
	if err != nil {
		return err
	}
	defer conn.Close()

	if err := proto.WriteFrame(conn, proto.TypeGetReq, []byte(remoteName)); err != nil {
		return err
	}
	f, err := os.Create(localDest)
	if err != nil {
		return err
	}
	defer f.Close()

	for {
		t, payload, err := proto.ReadFrame(conn)
		if err != nil {
			return err
		}
		switch t {
		case proto.TypeGetData:
			if _, err := f.Write(payload); err != nil {
				return err
			}
		case proto.TypeGetDone:
			return nil
		case proto.TypeError:
			return fmt.Errorf("server: %s", payload)
		default:
			return fmt.Errorf("unexpected frame type 0x%02x", t)
		}
	}
}

func (c *TCPClient) List() ([]string, error) {
	conn, err := c.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := proto.WriteFrame(conn, proto.TypeListReq, nil); err != nil {
		return nil, err
	}
	t, payload, err := proto.ReadFrame(conn)
	if err != nil {
		return nil, err
	}
	if t == proto.TypeError {
		return nil, fmt.Errorf("server: %s", payload)
	}
	if len(payload) == 0 {
		return nil, nil
	}
	return strings.Split(strings.TrimRight(string(payload), "\n"), "\n"), nil
}

func (c *TCPClient) Close() error { return nil }
