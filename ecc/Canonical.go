package ecc

import (
	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

// curveOrderMinusOne is L-1 in little-endian, where L is the order of the
// Curve25519 prime-order subgroup.
var curveOrderMinusOne = [32]byte{
	0xec, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
	0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
}

// IsCanonicalPublicKey reports whether u is a canonical Curve25519 public key
// as WhatsApp Web checks a prekey message's base key
// (WACryptoCurveKeyCanonicalCheck.isCanonical): the little-endian
// u-coordinate is below p = 2^255-19, and its Edwards25519 image (sign bit
// clear) is on the curve and in the prime-order subgroup. Keys made by
// X25519 from a clamped scalar always pass; low-order points, points on the
// twist and unreduced encodings do not.
func IsCanonicalPublicKey(u [32]byte) bool {
	if !belowFieldPrime(u) {
		return false
	}
	var x, one, num, den, y field.Element
	if _, err := x.SetBytes(u[:]); err != nil {
		return false
	}
	one.One()
	// y = (u-1)/(u+1); u = -1 gives den = 0, whose inverse is 0, as in Web.
	num.Subtract(&x, &one)
	den.Add(&x, &one)
	y.Multiply(&num, den.Invert(&den))
	p, err := new(edwards25519.Point).SetBytes(y.Bytes())
	if err != nil {
		return false
	}
	lMinusOne, err := edwards25519.NewScalar().SetCanonicalBytes(curveOrderMinusOne[:])
	if err != nil {
		return false
	}
	// [L]P = [L-1]P + P is the identity only in the prime-order subgroup.
	q := new(edwards25519.Point).ScalarMult(lMinusOne, p)
	q.Add(q, p)
	return q.Equal(edwards25519.NewIdentityPoint()) == 1
}

// belowFieldPrime reports whether the little-endian u is below 2^255-19.
func belowFieldPrime(u [32]byte) bool {
	if u[31] < 0x7f {
		return true
	}
	if u[31] > 0x7f {
		return false
	}
	for i := 30; i >= 1; i-- {
		if u[i] != 0xff {
			return true
		}
	}
	return u[0] < 0xed
}
