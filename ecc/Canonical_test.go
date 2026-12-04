package ecc

import (
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/curve25519"
)

func TestIsCanonicalPublicKey(t *testing.T) {
	for i := 0; i < 64; i++ {
		var priv [32]byte
		if _, err := rand.Read(priv[:]); err != nil {
			t.Fatal(err)
		}
		pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		if !IsCanonicalPublicKey([32]byte(pub)) {
			t.Fatalf("X25519 public key %x rejected", pub)
		}
	}
	le := func(b ...byte) (u [32]byte) { copy(u[:], b); return }
	p := le(0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f)
	pMinusOne := p
	pMinusOne[0] = 0xec
	nine := le(9)
	nineUnreduced := le(9 + 0xed)
	for i := 1; i < 31; i++ {
		nineUnreduced[i] = 0xff
	}
	nineUnreduced[31] = 0x7f
	nineTopBit := nine
	nineTopBit[31] |= 0x80
	// A point of order 8 on Curve25519 (from the libsodium low-order blocklist).
	order8 := le(0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
		0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00)
	// u = 2 is on the quadratic twist.
	twist := le(2)
	for name, tc := range map[string]struct {
		u    [32]byte
		want bool
	}{
		"base point":          {nine, true},
		"zero (order 2)":      {le(0), false},
		"one (order 4)":       {le(1), false},
		"p-1 (order 4)":       {pMinusOne, false},
		"order 8":             {order8, false},
		"p":                   {p, false},
		"base point plus p":   {nineUnreduced, false},
		"base point, top bit": {nineTopBit, false},
		"twist":               {twist, false},
	} {
		if got := IsCanonicalPublicKey(tc.u); got != tc.want {
			t.Errorf("%s: got %v want %v", name, got, tc.want)
		}
	}
}
