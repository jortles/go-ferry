package proto

import (
	"encoding/binary"
	"fmt"
	"io"
)

const ChunkSize = 32 * 1024 // 32 KB per chunk

type MsgType byte

const (
	TypePutReq  MsgType = 0x01 // payload: filename
	TypePutData MsgType = 0x02 // payload: raw bytes
	TypePutDone MsgType = 0x03 // payload: empty
	TypeGetReq  MsgType = 0x04 // payload: filename
	TypeGetData MsgType = 0x05 // payload: raw bytes
	TypeGetDone MsgType = 0x06 // payload: empty
	TypeListReq MsgType = 0x07 // payload: empty
	TypeListData MsgType = 0x08 // payload: newline-separated names
	TypeACK     MsgType = 0x09 // payload: empty
	TypeError   MsgType = 0x0A // payload: error string
)

// Frame: [4-byte big-endian length of (type+payload)][1-byte type][payload]

func WriteFrame(w io.Writer, t MsgType, payload []byte) error {
	length := uint32(1 + len(payload))
	if err := binary.Write(w, binary.BigEndian, length); err != nil {
		return err
	}
	if _, err := w.Write([]byte{byte(t)}); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func ReadFrame(r io.Reader) (MsgType, []byte, error) {
	var length uint32
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return 0, nil, err
	}
	if length < 1 || length > 64*1024*1024 {
		return 0, nil, fmt.Errorf("invalid frame length %d", length)
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return MsgType(buf[0]), buf[1:], nil
}
