package record

import (
	"crypto/mlkem"
	"errors"
	"fmt"

	"go.mau.fi/libsignal/ecc"
	"go.mau.fi/libsignal/keys/identity"
)

type KyberPreKey struct {
	ID         uint32
	Seed       []byte
	Signature  []byte
	Timestamp  int64
	LastResort bool
}

// KyberPreKeyIDLimit is the exclusive upper bound of kyber prekey IDs, which are sent as 3 bytes.
const KyberPreKeyIDLimit = 1<<24 - 1

var ErrKyberPreKeyIDOutOfRange = errors.New("kyber prekey ID out of range")

func GenerateKyberPreKey(id uint32, identityKey *identity.KeyPair, timestamp int64, lastResort bool) (*KyberPreKey, error) {
	if id >= KyberPreKeyIDLimit {
		return nil, fmt.Errorf("%w: %d", ErrKyberPreKeyIDOutOfRange, id)
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	sig := ecc.CalculateSignature(identityKey.PrivateKey(), dk.EncapsulationKey().Bytes())
	return &KyberPreKey{
		ID:         id,
		Seed:       dk.Bytes(),
		Signature:  sig[:],
		Timestamp:  timestamp,
		LastResort: lastResort,
	}, nil
}

func (k *KyberPreKey) decapsulationKey() (*mlkem.DecapsulationKey1024, error) {
	if k == nil {
		return nil, fmt.Errorf("missing kyber prekey")
	}
	return mlkem.NewDecapsulationKey1024(k.Seed)
}

func (k *KyberPreKey) PublicKey() ([]byte, error) {
	dk, err := k.decapsulationKey()
	if err != nil {
		return nil, err
	}
	return dk.EncapsulationKey().Bytes(), nil
}

func (k *KyberPreKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	dk, err := k.decapsulationKey()
	if err != nil {
		return nil, err
	}
	return dk.Decapsulate(ciphertext)
}
