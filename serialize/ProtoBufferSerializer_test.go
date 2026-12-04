package serialize

import (
	"crypto/hmac"
	"crypto/sha256"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/polymorfa/libsignal-protocol-go/protocol"
	"github.com/polymorfa/libsignal-protocol-go/util/keyhelper"
)

func TestSignalMessageMacCoversUnknownFields(t *testing.T) {
	sender, err := keyhelper.GenerateIdentityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := keyhelper.GenerateIdentityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	counter, prevCounter := uint32(0), uint32(0)
	body, err := proto.Marshal(&SignalMessage{
		RatchetKey:      sender.PublicKey().PublicKey().Serialize(),
		Counter:         &counter,
		PreviousCounter: &prevCounter,
		Ciphertext:      make([]byte, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	body = protowire.AppendTag(body, 7, protowire.VarintType)
	body = protowire.AppendVarint(body, 1)
	macInput := append([]byte{0x33}, body...)
	macKey := make([]byte, 32)
	h := hmac.New(sha256.New, macKey)
	h.Write(sender.PublicKey().PublicKey().Serialize())
	h.Write(receiver.PublicKey().PublicKey().Serialize())
	h.Write(macInput)
	serialized := append(macInput, h.Sum(nil)[:protocol.MacLength]...)

	msg, err := protocol.NewSignalMessageFromBytes(serialized, &ProtoBufSignalMessageSerializer{})
	if err != nil {
		t.Fatal(err)
	}
	if err = msg.VerifyMac(3, sender.PublicKey(), receiver.PublicKey(), macKey); err != nil {
		t.Fatalf("MAC over message with unknown field didn't verify: %v", err)
	}
}

// A JSON-serialized message must not carry the bytes its MAC is checked over:
// otherwise a forged message could pair an altered ciphertext with the
// original MAC input.
func TestJSONSignalMessageIgnoresMacInput(t *testing.T) {
	j := &JSONSignalMessageSerializer{}
	out := j.Serialize(&protocol.SignalMessageStructure{CipherText: []byte{1}, MacInput: []byte("covered")})
	if strings.Contains(string(out), "MacInput") {
		t.Fatalf("MacInput serialized: %s", out)
	}
	in, err := j.Deserialize([]byte(`{"CipherText":"AQ==","MacInput":"Y292ZXJlZA=="}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(in.MacInput) != 0 {
		t.Fatal("MacInput read from JSON")
	}
}
