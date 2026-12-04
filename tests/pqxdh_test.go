package tests

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/polymorfa/libsignal-protocol-go/ecc"
	"github.com/polymorfa/libsignal-protocol-go/keys/identity"
	"github.com/polymorfa/libsignal-protocol-go/keys/prekey"
	"github.com/polymorfa/libsignal-protocol-go/protocol"
	"github.com/polymorfa/libsignal-protocol-go/serialize"
	"github.com/polymorfa/libsignal-protocol-go/session"
	"github.com/polymorfa/libsignal-protocol-go/signalerror"
	"github.com/polymorfa/libsignal-protocol-go/state/record"
)

// InMemoryKyberPreKey implements store.KyberPreKey. Last-resort keys survive use.
type InMemoryKyberPreKey struct {
	keys     map[uint32]*record.KyberPreKey
	used     []uint32
	markFail error
}

func NewInMemoryKyberPreKey() *InMemoryKyberPreKey {
	return &InMemoryKyberPreKey{keys: make(map[uint32]*record.KyberPreKey)}
}

func (i *InMemoryKyberPreKey) LoadKyberPreKey(_ context.Context, id uint32) (*record.KyberPreKey, error) {
	return i.keys[id], nil
}

func (i *InMemoryKyberPreKey) MarkKyberPreKeyUsed(_ context.Context, id uint32) error {
	if i.markFail != nil {
		return i.markFail
	}
	i.used = append(i.used, id)
	if key := i.keys[id]; key != nil && !key.LastResort {
		delete(i.keys, id)
	}
	return nil
}

type waVectors struct {
	KEM struct {
		PKCS8Hex        string `json:"pkcs8Hex"`
		PublicKeyHex    string `json:"publicKeyHex"`
		CiphertextHex   string `json:"ciphertextHex"`
		SharedSecretHex string `json:"sharedSecretHex"`
	} `json:"kem"`
	PKMsg struct {
		Bob struct {
			RegistrationID        uint32 `json:"registrationId"`
			IdentityPrivateKeyHex string `json:"identityPrivateKeyHex"`
			IdentityPublicKey33   string `json:"identityPublicKey33Hex"`
			SignedPreKey          struct {
				ID            uint32 `json:"id"`
				PrivateKeyHex string `json:"privateKeyHex"`
				SignatureHex  string `json:"signatureHex"`
			} `json:"signedPreKey"`
			OneTimePreKey struct {
				ID            uint32 `json:"id"`
				PrivateKeyHex string `json:"privateKeyHex"`
			} `json:"oneTimePreKey"`
			KyberPreKey struct {
				ID           uint32 `json:"id"`
				PublicKeyHex string `json:"publicKeyHex"`
				PKCS8Hex     string `json:"pkcs8Hex"`
				SignatureHex string `json:"signatureHex"`
			} `json:"kyberPreKey"`
		} `json:"bob"`
		Alice struct {
			RegistrationID      uint32 `json:"registrationId"`
			IdentityPublicKey33 string `json:"identityPublicKey33Hex"`
		} `json:"alice"`
		KEMCiphertextHex string `json:"kemCiphertextHex"`
		Messages         []struct {
			Counter      uint32 `json:"counter"`
			PlaintextHex string `json:"plaintextHex"`
			PKMsgHex     string `json:"pkmsgHex"`
		} `json:"messages"`
	} `json:"pkmsg"`
	Signature struct {
		IdentityPublicKey33 string `json:"identityPublicKey33Hex"`
		KyberPublicKeyHex   string `json:"kyberPublicKeyHex"`
		SignatureHex        string `json:"signatureHex"`
	} `json:"signature"`
}

func loadWAVectors(t *testing.T) *waVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/pqxdh-wa-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v waVectors
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// seedFromPKCS8 extracts the 64-byte ML-KEM seed (d || z) from a PKCS#8
// "both" private key: OCTET STRING { SEQUENCE { OCTET STRING(64) seed, ... } }.
func seedFromPKCS8(t *testing.T, der []byte) []byte {
	t.Helper()
	marker := []byte{0x04, 0x40}
	idx := bytes.Index(der, marker)
	if idx < 0 || idx+2+64 > len(der) {
		t.Fatal("no 64-byte seed in PKCS#8 key")
	}
	return der[idx+2 : idx+2+64]
}

func mustPublicKey(t *testing.T, b []byte) ecc.ECPublicKeyable {
	t.Helper()
	key, err := ecc.DecodePoint(b, 0)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestWAWebKEMVector(t *testing.T) {
	v := loadWAVectors(t)
	dk, err := mlkem.NewDecapsulationKey1024(seedFromPKCS8(t, mustHex(t, v.KEM.PKCS8Hex)))
	if err != nil {
		t.Fatal(err)
	}
	if v.KEM.PublicKeyHex != "" && !bytes.Equal(dk.EncapsulationKey().Bytes(), mustHex(t, v.KEM.PublicKeyHex)) {
		t.Fatal("seed does not expand to the vector public key")
	}
	ss, err := dk.Decapsulate(mustHex(t, v.KEM.CiphertextHex))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ss, mustHex(t, v.KEM.SharedSecretHex)) {
		t.Fatal("decapsulated secret differs from WA Web's")
	}
}

func TestWAWebKyberSignatureVector(t *testing.T) {
	v := loadWAVectors(t)
	identityKey := mustPublicKey(t, mustHex(t, v.Signature.IdentityPublicKey33))
	kyberPublic := mustHex(t, v.Signature.KyberPublicKeyHex)
	sig := [64]byte(mustHex(t, v.Signature.SignatureHex))
	if len(kyberPublic) != 1568 {
		t.Fatalf("kyber public key length %d", len(kyberPublic))
	}
	if !ecc.VerifySignature(identityKey, kyberPublic, sig) {
		t.Fatal("WA Web signature over the raw ML-KEM key did not verify")
	}
	sig[0] ^= 1
	if ecc.VerifySignature(identityKey, kyberPublic, sig) {
		t.Fatal("tampered signature verified")
	}
}

type waBob struct {
	user       *user
	kyberStore *InMemoryKyberPreKey
	aliceAddr  *protocol.SignalAddress
	cipher     *session.Cipher
}

func newWABob(t *testing.T, v *waVectors, serializer *serialize.Serializer, withKyber bool) *waBob {
	t.Helper()
	ctx := context.Background()
	b := v.PKMsg.Bob
	identityPair := ecc.CreateKeyPair(mustHex(t, b.IdentityPrivateKeyHex))
	if !bytes.Equal(identityPair.PublicKey().Serialize(), mustHex(t, b.IdentityPublicKey33)) {
		t.Fatal("vector identity key pair mismatch")
	}
	u := &user{
		name:              "bob",
		deviceID:          0,
		identityKeyPair:   identity.NewKeyPair(identity.NewKey(identityPair.PublicKey()), identityPair.PrivateKey()),
		registrationID:    b.RegistrationID,
		sessionStore:      NewInMemorySession(serializer),
		preKeyStore:       NewInMemoryPreKey(),
		signedPreKeyStore: NewInMemorySignedPreKey(),
	}
	u.identityStore = NewInMemoryIdentityKey(u.identityKeyPair, u.registrationID)
	signed := ecc.CreateKeyPair(mustHex(t, b.SignedPreKey.PrivateKeyHex))
	_ = u.signedPreKeyStore.StoreSignedPreKey(ctx, b.SignedPreKey.ID,
		record.NewSignedPreKey(b.SignedPreKey.ID, 0, signed, [64]byte(mustHex(t, b.SignedPreKey.SignatureHex)), serializer.SignedPreKeyRecord))
	oneTime := ecc.CreateKeyPair(mustHex(t, b.OneTimePreKey.PrivateKeyHex))
	_ = u.preKeyStore.StorePreKey(ctx, b.OneTimePreKey.ID, record.NewPreKey(b.OneTimePreKey.ID, oneTime, serializer.PreKeyRecord))

	kyberStore := NewInMemoryKyberPreKey()
	if withKyber {
		kyberStore.keys[b.KyberPreKey.ID] = &record.KyberPreKey{
			ID:        b.KyberPreKey.ID,
			Seed:      seedFromPKCS8(t, mustHex(t, b.KyberPreKey.PKCS8Hex)),
			Signature: mustHex(t, b.KyberPreKey.SignatureHex),
		}
		pub, err := kyberStore.keys[b.KyberPreKey.ID].PublicKey()
		if err != nil || !bytes.Equal(pub, mustHex(t, b.KyberPreKey.PublicKeyHex)) {
			t.Fatal("vector kyber seed does not match its public key")
		}
	}
	aliceAddr := protocol.NewSignalAddress("alice", 0)
	u.buildSession(aliceAddr, serializer)
	if withKyber {
		u.sessionBuilder.SetKyberPreKeyStore(kyberStore)
	}
	return &waBob{user: u, kyberStore: kyberStore, aliceAddr: aliceAddr, cipher: session.NewCipher(u.sessionBuilder, aliceAddr)}
}

// TestWAWebPKMsgVectors decrypts two prekey messages that WA Web produced as
// Alice. Both carry the same Kyber ciphertext and use a v4 session.
func TestWAWebPKMsgVectors(t *testing.T) {
	ctx := context.Background()
	v := loadWAVectors(t)
	serializer := newSerializer()
	bob := newWABob(t, v, serializer, true)

	for i, m := range v.PKMsg.Messages {
		raw := mustHex(t, m.PKMsgHex)
		if raw[0] != 0x44 {
			t.Fatalf("message %d version byte %#x, want 0x44", i, raw[0])
		}
		msg, err := protocol.NewPreKeySignalMessageFromBytes(raw, serializer.PreKeySignalMessage, serializer.SignalMessage)
		if err != nil {
			t.Fatalf("message %d: parse: %v", i, err)
		}
		if msg.KyberPreKeyID().IsEmpty || msg.KyberPreKeyID().Value != v.PKMsg.Bob.KyberPreKey.ID {
			t.Fatalf("message %d: kyber prekey id %v", i, msg.KyberPreKeyID())
		}
		if !bytes.Equal(msg.KyberCiphertext(), mustHex(t, v.PKMsg.KEMCiphertextHex)) {
			t.Fatalf("message %d: kyber ciphertext differs", i)
		}
		if msg.RegistrationID() != v.PKMsg.Alice.RegistrationID {
			t.Fatalf("message %d: registration id %d", i, msg.RegistrationID())
		}
		plaintext, err := bob.cipher.DecryptMessage(ctx, msg)
		if err != nil {
			t.Fatalf("message %d: decrypt: %v", i, err)
		}
		if !bytes.Equal(plaintext, mustHex(t, m.PlaintextHex)) {
			t.Fatalf("message %d: plaintext differs", i)
		}
	}
	rec, _ := bob.user.sessionStore.LoadSession(ctx, bob.aliceAddr)
	if got := rec.SessionState().Version(); got != protocol.PQXDHVersion {
		t.Fatalf("session version %d, want %d", got, protocol.PQXDHVersion)
	}
	// The one-time Kyber key is consumed once, by the message that built the session.
	if len(bob.kyberStore.used) != 1 || bob.kyberStore.used[0] != v.PKMsg.Bob.KyberPreKey.ID {
		t.Fatalf("kyber prekeys marked used: %v", bob.kyberStore.used)
	}

	// Bob's reply on the PQ session is a v4 SignalMessage.
	reply, err := bob.cipher.Encrypt(ctx, []byte("reply"))
	if err != nil {
		t.Fatal(err)
	}
	if reply.Type() != protocol.WHISPER_TYPE || reply.Serialize()[0] != 0x44 {
		t.Fatalf("reply type %d version byte %#x", reply.Type(), reply.Serialize()[0])
	}
}

func TestWAWebPKMsgWithoutKyberKeyFails(t *testing.T) {
	ctx := context.Background()
	v := loadWAVectors(t)
	serializer := newSerializer()
	bob := newWABob(t, v, serializer, false)
	msg, err := protocol.NewPreKeySignalMessageFromBytes(mustHex(t, v.PKMsg.Messages[0].PKMsgHex), serializer.PreKeySignalMessage, serializer.SignalMessage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bob.cipher.DecryptMessage(ctx, msg); err == nil {
		t.Fatal("decrypted a PQXDH message without a Kyber prekey")
	}
	if ok, _ := bob.user.preKeyStore.ContainsPreKey(ctx, v.PKMsg.Bob.OneTimePreKey.ID); !ok {
		t.Fatal("classic one-time prekey consumed by a failed PQXDH message")
	}
}

func newKyberUser(t *testing.T, name string, serializer *serialize.Serializer) (*user, *InMemoryKyberPreKey, *record.KyberPreKey) {
	t.Helper()
	u := newUser(name, 1, serializer)
	store := NewInMemoryKyberPreKey()
	key, err := record.GenerateKyberPreKey(4242, u.identityKeyPair, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	store.keys[key.ID] = key
	return u, store, key
}

func pqBundle(t *testing.T, u *user, key *record.KyberPreKey) *prekey.Bundle {
	t.Helper()
	b := prekey.NewBundle(u.registrationID, u.deviceID, u.preKeys[0].ID(), u.signedPreKey.ID(),
		u.preKeys[0].KeyPair().PublicKey(), u.signedPreKey.KeyPair().PublicKey(), u.signedPreKey.Signature(),
		u.identityKeyPair.PublicKey())
	if key != nil {
		pub, err := key.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		b.SetKyberPreKey(key.ID, pub, key.Signature)
	}
	return b
}

// TestPQXDHRoundTripPersistsPendingKyberState checks a Go-to-Go PQ session,
// including the case where Alice's first prekey message is lost and her
// session record went through storage before the second one.
func TestPQXDHRoundTripPersistsPendingKyberState(t *testing.T) {
	ctx := context.Background()
	serializer := newSerializer()
	alice := newUser("alice", 1, serializer)
	bob, bobKyber, bobKey := newKyberUser(t, "bob", serializer)
	alice.buildSession(bob.address, serializer)
	bob.buildSession(alice.address, serializer)
	bob.sessionBuilder.SetKyberPreKeyStore(bobKyber)

	if err := alice.sessionBuilder.ProcessBundle(ctx, pqBundle(t, bob, bobKey)); err != nil {
		t.Fatal(err)
	}
	aliceCipher := session.NewCipher(alice.sessionBuilder, bob.address)
	if _, err := aliceCipher.Encrypt(ctx, []byte("lost")); err != nil {
		t.Fatal(err)
	}

	// Round-trip Alice's session through the serializer that HyperMeow uses.
	rec, _ := alice.sessionStore.LoadSession(ctx, bob.address)
	restored, err := record.NewSessionFromBytes(rec.Serialize(), serializer.Session, serializer.State)
	if err != nil {
		t.Fatal(err)
	}
	_ = alice.sessionStore.StoreSession(ctx, bob.address, restored)

	second, err := aliceCipher.Encrypt(ctx, []byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	if second.Type() != protocol.PREKEY_TYPE || second.Serialize()[0] != 0x44 {
		t.Fatalf("second message type %d version %#x", second.Type(), second.Serialize()[0])
	}
	pk, err := protocol.NewPreKeySignalMessageFromBytes(second.Serialize(), serializer.PreKeySignalMessage, serializer.SignalMessage)
	if err != nil {
		t.Fatal(err)
	}
	if pk.KyberPreKeyID().IsEmpty || pk.KyberPreKeyID().Value != bobKey.ID || len(pk.KyberCiphertext()) != mlkem.CiphertextSize1024 {
		t.Fatal("pending Kyber state was not persisted")
	}
	bobCipher := session.NewCipher(bob.sessionBuilder, alice.address)
	plain, err := bobCipher.DecryptMessage(ctx, pk)
	if err != nil || string(plain) != "second" {
		t.Fatalf("bob decrypt: %q %v", plain, err)
	}
	if _, ok := bobKyber.keys[bobKey.ID]; ok {
		t.Fatal("one-time Kyber prekey not removed after use")
	}

	reply, err := bobCipher.Encrypt(ctx, []byte("reply"))
	if err != nil {
		t.Fatal(err)
	}
	sm, err := protocol.NewSignalMessageFromBytes(reply.Serialize(), serializer.SignalMessage)
	if err != nil {
		t.Fatal(err)
	}
	plain, err = aliceCipher.Decrypt(ctx, sm)
	if err != nil || string(plain) != "reply" {
		t.Fatalf("alice decrypt: %q %v", plain, err)
	}
	// Alice's next message is a plain v4 message once Bob has answered.
	next, err := aliceCipher.Encrypt(ctx, []byte("next"))
	if err != nil {
		t.Fatal(err)
	}
	if next.Type() != protocol.WHISPER_TYPE || next.Serialize()[0] != 0x44 {
		t.Fatalf("next type %d version %#x", next.Type(), next.Serialize()[0])
	}
}

func TestClassicSessionKeepsVersion3(t *testing.T) {
	ctx := context.Background()
	serializer := newSerializer()
	alice := newUser("alice", 1, serializer)
	bob, bobKyber, _ := newKyberUser(t, "bob", serializer)
	alice.buildSession(bob.address, serializer)
	bob.buildSession(alice.address, serializer)
	bob.sessionBuilder.SetKyberPreKeyStore(bobKyber)
	if err := alice.sessionBuilder.ProcessBundle(ctx, pqBundle(t, bob, nil)); err != nil {
		t.Fatal(err)
	}
	msg, err := session.NewCipher(alice.sessionBuilder, bob.address).Encrypt(ctx, []byte("classic"))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Serialize()[0] != 0x33 {
		t.Fatalf("classic version byte %#x", msg.Serialize()[0])
	}
	pk, err := protocol.NewPreKeySignalMessageFromBytes(msg.Serialize(), serializer.PreKeySignalMessage, serializer.SignalMessage)
	if err != nil {
		t.Fatal(err)
	}
	if !pk.KyberPreKeyID().IsEmpty || pk.KyberCiphertext() != nil {
		t.Fatal("classic prekey message carries Kyber fields")
	}
	plain, err := session.NewCipher(bob.sessionBuilder, alice.address).DecryptMessage(ctx, pk)
	if err != nil || string(plain) != "classic" {
		t.Fatalf("decrypt: %q %v", plain, err)
	}
	if len(bobKyber.used) != 0 {
		t.Fatal("classic message consumed a Kyber prekey")
	}
}

func TestPQXDHRejectsBadKyberSignature(t *testing.T) {
	ctx := context.Background()
	serializer := newSerializer()
	alice := newUser("alice", 1, serializer)
	bob, _, bobKey := newKyberUser(t, "bob", serializer)
	alice.buildSession(bob.address, serializer)
	bundle := pqBundle(t, bob, bobKey)
	sig := append([]byte(nil), bundle.KyberPreKeySignature()...)
	sig[10] ^= 0x80
	bundle.SetKyberPreKey(bundle.KyberPreKeyID().Value, bundle.KyberPreKeyPublic(), sig)
	if err := alice.sessionBuilder.ProcessBundle(ctx, bundle); !errors.Is(err, signalerror.ErrInvalidSignature) {
		t.Fatalf("got %v, want ErrInvalidSignature", err)
	}
	rec, _ := alice.sessionStore.LoadSession(ctx, bob.address)
	if !rec.IsFresh() {
		t.Fatal("bad Kyber signature left a session behind")
	}
}

// A WA Web sender whose PQ gate turns off frames a v4 session's messages with
// 0x33. The MAC covers the version byte, so the receiver accepts either.
func TestDecryptAcceptsEitherSupportedVersionByte(t *testing.T) {
	ctx := context.Background()
	serializer := newSerializer()
	alice := newUser("alice", 1, serializer)
	bob, bobKyber, bobKey := newKyberUser(t, "bob", serializer)
	alice.buildSession(bob.address, serializer)
	bob.buildSession(alice.address, serializer)
	bob.sessionBuilder.SetKyberPreKeyStore(bobKyber)
	if err := alice.sessionBuilder.ProcessBundle(ctx, pqBundle(t, bob, bobKey)); err != nil {
		t.Fatal(err)
	}
	aliceCipher := session.NewCipher(alice.sessionBuilder, bob.address)
	first, _ := aliceCipher.Encrypt(ctx, []byte("hi"))
	pk, _ := protocol.NewPreKeySignalMessageFromBytes(first.Serialize(), serializer.PreKeySignalMessage, serializer.SignalMessage)
	bobCipher := session.NewCipher(bob.sessionBuilder, alice.address)
	if _, err := bobCipher.DecryptMessage(ctx, pk); err != nil {
		t.Fatal(err)
	}
	reply, _ := bobCipher.Encrypt(ctx, []byte("r"))
	sm, _ := protocol.NewSignalMessageFromBytes(reply.Serialize(), serializer.SignalMessage)
	if _, err := aliceCipher.Decrypt(ctx, sm); err != nil {
		t.Fatal(err)
	}

	// Re-frame Alice's next message with 0x33 and recompute nothing: the MAC
	// then fails. This shows the version byte is authenticated.
	next, _ := aliceCipher.Encrypt(ctx, []byte("x"))
	tampered := append([]byte(nil), next.Serialize()...)
	tampered[0] = 0x33
	tm, err := protocol.NewSignalMessageFromBytes(tampered, serializer.SignalMessage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bobCipher.Decrypt(ctx, tm); err == nil {
		t.Fatal("decrypted a message whose version byte was altered")
	}

	// Frame Alice's sends as v3, as Web does with its PQ gate off. Bob's v4
	// session still decrypts because the MAC covers the received byte.
	rec, _ := alice.sessionStore.LoadSession(ctx, bob.address)
	rec.SessionState().SetVersion(protocol.CurrentVersion)
	legacy, err := aliceCipher.Encrypt(ctx, []byte("legacy-framed"))
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Serialize()[0] != 0x33 {
		t.Fatalf("legacy version byte %#x", legacy.Serialize()[0])
	}
	lm, _ := protocol.NewSignalMessageFromBytes(legacy.Serialize(), serializer.SignalMessage)
	plain, err := bobCipher.Decrypt(ctx, lm)
	if err != nil || string(plain) != "legacy-framed" {
		t.Fatalf("v3-framed message on a v4 session: %q %v", plain, err)
	}
}

// A prekey message whose base key is a low-order point is refused before any
// session state or one-time key is touched, as WASignalCipher does.
func TestPreKeyMessageRejectsNonCanonicalBaseKey(t *testing.T) {
	ctx := context.Background()
	serializer := newSerializer()
	alice := newUser("alice", 1, serializer)
	bob, bobKyber, bobKey := newKyberUser(t, "bob", serializer)
	alice.buildSession(bob.address, serializer)
	bob.buildSession(alice.address, serializer)
	bob.sessionBuilder.SetKyberPreKeyStore(bobKyber)
	if err := alice.sessionBuilder.ProcessBundle(ctx, pqBundle(t, bob, bobKey)); err != nil {
		t.Fatal(err)
	}
	msg, err := session.NewCipher(alice.sessionBuilder, bob.address).Encrypt(ctx, []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	pk, err := protocol.NewPreKeySignalMessageFromBytes(msg.Serialize(), serializer.PreKeySignalMessage, serializer.SignalMessage)
	if err != nil {
		t.Fatal(err)
	}
	for name, u := range map[string][32]byte{"zero": {}, "one": {1}} {
		t.Run(name, func(t *testing.T) {
			forged, err := protocol.NewPQPreKeySignalMessage(pk.MessageVersion(), pk.RegistrationID(), pk.PreKeyID(),
				pk.SignedPreKeyID(), pk.KyberPreKeyID(), pk.KyberCiphertext(), ecc.NewDjbECPublicKey(u),
				pk.IdentityKey(), pk.WhisperMessage(), serializer.PreKeySignalMessage, serializer.SignalMessage)
			if err != nil {
				t.Fatal(err)
			}
			_, err = session.NewCipher(bob.sessionBuilder, alice.address).DecryptMessage(ctx, forged)
			if !errors.Is(err, signalerror.ErrBaseKeyNotCanonical) {
				t.Fatalf("got %v, want ErrBaseKeyNotCanonical", err)
			}
			if len(bobKyber.used) != 0 || len(bobKyber.keys) != 1 {
				t.Fatal("refused message consumed a Kyber prekey")
			}
			rec, _ := bob.sessionStore.LoadSession(ctx, alice.address)
			if !rec.IsFresh() {
				t.Fatal("refused message left a session behind")
			}
		})
	}
	// The untouched message still decrypts afterwards.
	plain, err := session.NewCipher(bob.sessionBuilder, alice.address).DecryptMessage(ctx, pk)
	if err != nil || string(plain) != "hi" {
		t.Fatalf("decrypt: %q %v", plain, err)
	}
}

func TestKyberPreKeyIDLimit(t *testing.T) {
	u := newUser("alice", 1, newSerializer())
	if _, err := record.GenerateKyberPreKey(record.KyberPreKeyIDLimit-1, u.identityKeyPair, 0, true); err != nil {
		t.Fatalf("highest ID: %v", err)
	}
	if _, err := record.GenerateKyberPreKey(record.KyberPreKeyIDLimit, u.identityKeyPair, 0, false); !errors.Is(err, record.ErrKyberPreKeyIDOutOfRange) {
		t.Fatalf("got %v, want ErrKyberPreKeyIDOutOfRange", err)
	}
}

// A second prekey message for an established PQXDH session can arrive framed
// as v3 when the sender's PQ gate turns off before Bob replies. Bob matches the
// session by base key, as WASignalCipher.findMatchingSession does, instead of
// reloading the one-time prekey the first message consumed.
func TestPQXDHPreKeyMessageMatchesSessionAcrossFraming(t *testing.T) {
	ctx := context.Background()
	serializer := newSerializer()
	alice := newUser("alice", 1, serializer)
	bob, bobKyber, bobKey := newKyberUser(t, "bob", serializer)
	alice.buildSession(bob.address, serializer)
	bob.buildSession(alice.address, serializer)
	bob.sessionBuilder.SetKyberPreKeyStore(bobKyber)
	if err := alice.sessionBuilder.ProcessBundle(ctx, pqBundle(t, bob, bobKey)); err != nil {
		t.Fatal(err)
	}
	aliceCipher := session.NewCipher(alice.sessionBuilder, bob.address)
	bobCipher := session.NewCipher(bob.sessionBuilder, alice.address)
	decrypt := func(msg protocol.CiphertextMessage, want string) {
		t.Helper()
		pk, err := protocol.NewPreKeySignalMessageFromBytes(msg.Serialize(), serializer.PreKeySignalMessage, serializer.SignalMessage)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := bobCipher.DecryptMessage(ctx, pk)
		if err != nil || string(plain) != want {
			t.Fatalf("decrypt %q: %q %v", want, plain, err)
		}
	}
	first, err := aliceCipher.Encrypt(ctx, []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	decrypt(first, "first")

	rec, _ := alice.sessionStore.LoadSession(ctx, bob.address)
	rec.SessionState().SetVersion(protocol.CurrentVersion)
	second, err := aliceCipher.Encrypt(ctx, []byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	if second.Type() != protocol.PREKEY_TYPE || second.Serialize()[0] != 0x33 {
		t.Fatalf("second message type %d version %#x", second.Type(), second.Serialize()[0])
	}
	decrypt(second, "second")
}

// When the Kyber prekey cannot be marked as used, the session is already
// stored, so the message is still delivered rather than lost.
func TestKyberMarkFailureStillDeliversMessage(t *testing.T) {
	ctx := context.Background()
	serializer := newSerializer()
	alice := newUser("alice", 1, serializer)
	bob, bobKyber, bobKey := newKyberUser(t, "bob", serializer)
	alice.buildSession(bob.address, serializer)
	bob.buildSession(alice.address, serializer)
	bob.sessionBuilder.SetKyberPreKeyStore(bobKyber)
	bobKyber.markFail = errors.New("store unavailable")
	if err := alice.sessionBuilder.ProcessBundle(ctx, pqBundle(t, bob, bobKey)); err != nil {
		t.Fatal(err)
	}
	msg, err := session.NewCipher(alice.sessionBuilder, bob.address).Encrypt(ctx, []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	pk, err := protocol.NewPreKeySignalMessageFromBytes(msg.Serialize(), serializer.PreKeySignalMessage, serializer.SignalMessage)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := session.NewCipher(bob.sessionBuilder, alice.address).DecryptMessage(ctx, pk)
	if err != nil || string(plain) != "hi" {
		t.Fatalf("decrypt: %q %v", plain, err)
	}
	if _, ok := bobKyber.keys[bobKey.ID]; !ok {
		t.Fatal("Kyber prekey removed although marking failed")
	}
}
