package fpsync

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

func TestATCCodecUsesLittleEndianBinaryPlist(t *testing.T) {
	message := map[string]any{"Command": "Synthetic", "Session": uint64(1)}
	var encoded bytes.Buffer
	if err := writeATCMessage(&encoded, message); err != nil {
		t.Fatal(err)
	}
	data := encoded.Bytes()
	if got := binary.LittleEndian.Uint32(data[:4]); got != uint32(len(data)-4) {
		t.Fatalf("ATC little-endian length = %d, want %d", got, len(data)-4)
	}
	if !bytes.HasPrefix(data[4:], []byte("bplist00")) {
		t.Fatalf("ATC payload is not a binary plist: %x", data[4:12])
	}
	decoded, err := readATCMessage(bytes.NewReader(data))
	if err != nil || decoded["Command"] != "Synthetic" {
		t.Fatalf("decoded ATC message = %+v, %v", decoded, err)
	}
	binary.BigEndian.PutUint32(data[:4], uint32(len(data)-4))
	if _, err := readATCMessage(bytes.NewReader(data)); err == nil {
		t.Fatal("big-endian ATC length was accepted")
	}
}

type boundedWriter struct {
	bytes.Buffer
	maximum int
}

func (w *boundedWriter) Write(data []byte) (int, error) {
	if len(data) > w.maximum {
		data = data[:w.maximum]
	}
	return w.Buffer.Write(data)
}

func TestATCCodecHandlesShortWrites(t *testing.T) {
	writer := &boundedWriter{maximum: 3}
	if err := writeATCMessage(writer, map[string]any{"Command": "Synthetic"}); err != nil {
		t.Fatal(err)
	}
	if _, err := readATCMessage(bytes.NewReader(writer.Bytes())); err != nil {
		t.Fatal(err)
	}
}

func TestCapabilitiesRequireGrappaV1(t *testing.T) {
	message := capabilitiesMessage(1)
	if err := validateCapabilities(message); err != nil {
		t.Fatal(err)
	}
	if err := validateCapabilities(capabilitiesMessage(2)); err == nil {
		t.Fatal("unknown Grappa protocol version was accepted")
	}
}

type scriptedATC struct {
	replies []map[string]any
	sent    []map[string]any
}

func (s *scriptedATC) send(message map[string]any) error {
	s.sent = append(s.sent, message)
	return nil
}

func (s *scriptedATC) receive(time.Duration) (map[string]any, error) {
	if len(s.replies) == 0 {
		return nil, fmt.Errorf("script exhausted")
	}
	message := s.replies[0]
	s.replies = s.replies[1:]
	return message, nil
}

func (s *scriptedATC) close() error { return nil }

func capabilitiesMessage(protocolVersion uint64) map[string]any {
	return map[string]any{
		"Command": "Capabilities",
		"Params": map[string]any{
			"GrappaSupportInfo": map[string]any{
				"version": uint64(1), "protocolVersion": protocolVersion, "deviceType": uint64(0),
			},
		},
	}
}

func TestATCStateMachineRequiresMappedTransitions(t *testing.T) {
	ready := map[string]any{
		"Command": "ReadyForSync", "Session": uint64(1),
		"Params": map[string]any{"DeviceInfo": map[string]any{"Grappa": []byte("ready")}},
	}
	transport := &scriptedATC{replies: []map[string]any{
		capabilitiesMessage(1),
		{"Command": "SyncAllowed"},
		ready,
		{"Command": "SyncFinished", "Session": uint64(1)},
	}}
	grappa, err := requestATCSync(transport, make([]byte, expectedStep2GrappaBytes), discardedArtifacts{}, nil)
	if err != nil || string(grappa) != "ready" || len(transport.sent) != 1 || transport.sent[0]["Command"] != "RequestingSync" {
		t.Fatalf("request sync = %q, sent=%+v, %v", grappa, transport.sent, err)
	}
	if err := finishATCSync(transport, discardedArtifacts{}, nil); err != nil {
		t.Fatal(err)
	}
	if len(transport.sent) != 2 || transport.sent[1]["Command"] != "FinishedSyncingMetadata" {
		t.Fatalf("finish sent = %+v", transport.sent)
	}

	unknown := &scriptedATC{replies: []map[string]any{capabilitiesMessage(2)}}
	if _, err := requestATCSync(unknown, make([]byte, expectedStep2GrappaBytes), discardedArtifacts{}, nil); err == nil {
		t.Fatal("unknown protocol version reached RequestingSync")
	}
	wrongSession := &scriptedATC{replies: []map[string]any{{"Command": "SyncFinished", "Session": uint64(2)}}}
	if err := finishATCSync(wrongSession, discardedArtifacts{}, nil); err == nil {
		t.Fatal("SyncFinished for another session was accepted")
	}
}
