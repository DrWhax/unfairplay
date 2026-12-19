package fpsync

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	ios "github.com/danielpaulus/go-ios/ios"
	"howett.net/plist"
)

const (
	atcServiceName         = "com.apple.atc"
	maximumATCMessageBytes = 1 << 20
)

type atcTransport interface {
	send(map[string]any) error
	receive(time.Duration) (map[string]any, error)
	close() error
}

type liveATCTransport struct {
	connection ios.DeviceConnectionInterface
}

func newLiveATCTransport(device ios.DeviceEntry) (*liveATCTransport, error) {
	connection, err := ios.ConnectToService(device, atcServiceName)
	if err != nil {
		return nil, fmt.Errorf("connect to ATC: %w", err)
	}
	return &liveATCTransport{connection: connection}, nil
}

func marshalATCMessage(message map[string]any) ([]byte, error) {
	payload, err := plist.Marshal(message, plist.BinaryFormat)
	if err != nil {
		return nil, fmt.Errorf("encode ATC plist: %w", err)
	}
	if len(payload) == 0 || len(payload) > maximumATCMessageBytes {
		return nil, fmt.Errorf("ATC plist has invalid length %d", len(payload))
	}
	return payload, nil
}

func writeATCMessage(writer io.Writer, message map[string]any) error {
	payload, err := marshalATCMessage(message)
	if err != nil {
		return err
	}
	header := make([]byte, 4)
	binary.LittleEndian.PutUint32(header, uint32(len(payload)))
	if err := writeAll(writer, header); err != nil {
		return fmt.Errorf("write ATC length: %w", err)
	}
	if err := writeAll(writer, payload); err != nil {
		return fmt.Errorf("write ATC plist: %w", err)
	}
	return nil
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		written, err := writer.Write(data)
		if err != nil {
			return err
		}
		if written <= 0 || written > len(data) {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

func readATCMessage(reader io.Reader) (map[string]any, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, fmt.Errorf("read ATC length: %w", err)
	}
	length := binary.LittleEndian.Uint32(header)
	if length == 0 || length > maximumATCMessageBytes {
		return nil, fmt.Errorf("ATC plist length %d is invalid", length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, fmt.Errorf("read ATC plist: %w", err)
	}
	var message map[string]any
	if _, err := plist.Unmarshal(payload, &message); err != nil {
		return nil, fmt.Errorf("decode ATC plist: %w", err)
	}
	if _, err := atcCommand(message); err != nil {
		return nil, err
	}
	return message, nil
}

func (t *liveATCTransport) send(message map[string]any) error {
	connection := t.connection.Conn()
	if connection == nil {
		return fmt.Errorf("ATC connection has no network transport")
	}
	if err := connection.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return fmt.Errorf("set ATC write deadline: %w", err)
	}
	defer connection.SetWriteDeadline(time.Time{})
	return writeATCMessage(t.connection, message)
}

func (t *liveATCTransport) receive(timeout time.Duration) (map[string]any, error) {
	connection := t.connection.Conn()
	if connection == nil {
		return nil, fmt.Errorf("ATC connection has no network transport")
	}
	if err := connection.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("set ATC read deadline: %w", err)
	}
	defer connection.SetReadDeadline(time.Time{})
	message, err := readATCMessage(t.connection)
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return nil, fmt.Errorf("ATC receive timed out: %w", err)
	}
	return message, err
}

func (t *liveATCTransport) close() error {
	return t.connection.Close()
}

func atcCommand(message map[string]any) (string, error) {
	command, ok := message["Command"].(string)
	if !ok || command == "" {
		return "", fmt.Errorf("ATC reply has no string Command")
	}
	return command, nil
}

func plistDictionary(value any, name string) (map[string]any, error) {
	dictionary, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not a dictionary", name)
	}
	return dictionary, nil
}

func plistUnsigned(value any) (uint64, bool) {
	switch number := value.(type) {
	case uint64:
		return number, true
	case uint32:
		return uint64(number), true
	case uint:
		return uint64(number), true
	case int64:
		return uint64(number), number >= 0
	case int32:
		return uint64(number), number >= 0
	case int:
		return uint64(number), number >= 0
	default:
		return 0, false
	}
}

func validateCapabilities(message map[string]any) error {
	params, err := plistDictionary(message["Params"], "ATC Capabilities Params")
	if err != nil {
		return err
	}
	support, err := plistDictionary(params["GrappaSupportInfo"], "ATC GrappaSupportInfo")
	if err != nil {
		return err
	}
	version, versionOK := plistUnsigned(support["version"])
	protocolVersion, protocolOK := plistUnsigned(support["protocolVersion"])
	_, deviceTypeOK := plistUnsigned(support["deviceType"])
	if !versionOK || !protocolOK || version != 1 || protocolVersion != 1 {
		return fmt.Errorf("ATC device does not advertise mapped Grappa protocol version 1")
	}
	if !deviceTypeOK {
		return fmt.Errorf("ATC Capabilities has no integer deviceType")
	}
	return nil
}

func requireATCSession(message map[string]any, expected uint64) error {
	session, ok := plistUnsigned(message["Session"])
	if !ok || session != expected {
		return fmt.Errorf("ATC %v has an unexpected session", message["Command"])
	}
	return nil
}

func reportProgress(writer io.Writer, format string, values ...any) {
	if writer != nil {
		fmt.Fprintf(writer, format+"\n", values...)
	}
}

func requestATCSync(transport atcTransport, grappa []byte, artifacts artifactSink, progress io.Writer) ([]byte, error) {
	if len(grappa) != expectedStep2GrappaBytes {
		return nil, fmt.Errorf("RequestingSync Grappa has %d bytes, want %d", len(grappa), expectedStep2GrappaBytes)
	}
	sawCapabilities := false
	sawSyncAllowed := false
	for index := range 10 {
		message, err := transport.receive(5 * time.Second)
		if err != nil {
			return nil, fmt.Errorf("receive ATC startup message %d: %w", index, err)
		}
		command, err := atcCommand(message)
		if err != nil {
			return nil, err
		}
		reportProgress(progress, "3u sync: ATC startup %s", command)
		switch command {
		case "Capabilities":
			if err := validateCapabilities(message); err != nil {
				return nil, err
			}
			sawCapabilities = true
		case "SyncAllowed":
			sawSyncAllowed = true
		case "SyncFailed", "SyncFinished":
			return nil, fmt.Errorf("ATC stopped before RequestingSync with %s", command)
		}
		if sawCapabilities && sawSyncAllowed {
			break
		}
	}
	if !sawCapabilities || !sawSyncAllowed {
		return nil, fmt.Errorf("ATC did not advertise Grappa v1 and allow synchronization")
	}

	request := map[string]any{
		"Command": "RequestingSync",
		"Session": uint64(1),
		"Params": map[string]any{
			"HostInfo": map[string]any{
				"SyncHostName":      "pc",
				"SyncedDataclasses": []any{},
				"Version":           "12.6.0.100",
				"Grappa":            grappa,
				"LibraryID":         "5AC547BA5322B210",
			},
			"Dataclasses":      []string{"Keybag"},
			"DataclassAnchors": map[string]any{},
		},
	}
	encoded, err := marshalATCMessage(request)
	if err != nil {
		return nil, err
	}
	if err := artifacts.save("requesting_sync.plist", encoded); err != nil {
		return nil, fmt.Errorf("save private RequestingSync plist: %w", err)
	}
	if err := transport.send(request); err != nil {
		return nil, fmt.Errorf("send ATC RequestingSync: %w", err)
	}
	reportProgress(progress, "3u sync: sent ATC RequestingSync")
	for index := range 12 {
		message, err := transport.receive(5 * time.Second)
		if err != nil {
			return nil, fmt.Errorf("receive ATC RequestingSync message %d: %w", index, err)
		}
		command, err := atcCommand(message)
		if err != nil {
			return nil, err
		}
		reportProgress(progress, "3u sync: ATC RequestingSync %s", command)
		if command == "SyncFailed" || command == "SyncFinished" {
			return nil, fmt.Errorf("ATC returned %s before ReadyForSync", command)
		}
		if command != "ReadyForSync" {
			continue
		}
		if err := requireATCSession(message, 1); err != nil {
			return nil, err
		}
		params, err := plistDictionary(message["Params"], "ReadyForSync Params")
		if err != nil {
			return nil, err
		}
		deviceInfo, err := plistDictionary(params["DeviceInfo"], "ReadyForSync DeviceInfo")
		if err != nil {
			return nil, err
		}
		readyGrappa, ok := deviceInfo["Grappa"].([]byte)
		if !ok || len(readyGrappa) == 0 || len(readyGrappa) > maximumGrappaBytes {
			return nil, fmt.Errorf("ReadyForSync has no bounded byte Grappa")
		}
		return append([]byte(nil), readyGrappa...), nil
	}
	return nil, fmt.Errorf("ATC did not return ReadyForSync")
}

func finishATCSync(transport atcTransport, artifacts artifactSink, progress io.Writer) error {
	message := map[string]any{
		"Command": "FinishedSyncingMetadata",
		"Session": uint64(1),
		"Params": map[string]any{
			"SyncTypes":        map[string]any{"VoiceMemo": uint64(1), "Ringtone": uint64(1), "Media": uint64(1)},
			"DataclassAnchors": map[string]any{"Data": "0", "Book": "0", "Media": "0"},
		},
	}
	encoded, err := marshalATCMessage(message)
	if err != nil {
		return err
	}
	if err := artifacts.save("finished_syncing_metadata.plist", encoded); err != nil {
		return fmt.Errorf("save private FinishedSyncingMetadata plist: %w", err)
	}
	if err := transport.send(message); err != nil {
		return fmt.Errorf("send ATC FinishedSyncingMetadata: %w", err)
	}
	reportProgress(progress, "3u sync: sent ATC FinishedSyncingMetadata")
	for index := range 5 {
		reply, err := transport.receive(3 * time.Second)
		if err != nil {
			return fmt.Errorf("receive ATC finish message %d: %w", index, err)
		}
		command, err := atcCommand(reply)
		if err != nil {
			return err
		}
		reportProgress(progress, "3u sync: ATC finish %s", command)
		if command == "SyncFailed" {
			return fmt.Errorf("ATC returned SyncFailed after response import")
		}
		if command == "SyncFinished" {
			if err := requireATCSession(reply, 1); err != nil {
				return err
			}
			return nil
		}
	}
	return fmt.Errorf("ATC did not confirm SyncFinished")
}
