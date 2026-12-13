//go:build !constantTime

package bn256

// For details of the algorithms used, see "Multiplication and Squaring on
// Pairing-Friendly Fields, Devegili et al.
// http://eprint.iacr.org/2006/471.pdf.

import (
	"math/big"
)

// gfP12 implements the field of size p¹² as a quadratic extension of gfP6
// where ω²=τ.
type gfP12 struct {
	x, y gfP6 // value is xω + y
}

var gfP12Gen = &gfP12{
	x: gfP6{
		x: gfP2{
			x: gfP{0x62d608d6bb67a4fb, 0x9a66ec93f0c2032f, 0x5391628e924e1a34, 0x2162dbf7de801d0e},
			y: gfP{0x3e0c1a72bf08eb4f, 0x4972ec05990a5ecc, 0xf7b9a407ead8007e, 0x3ca04c613572ce49},
		},
		y: gfP2{
			x: gfP{0xace536a5607c910e, 0xda93774a941ddd40, 0x5de0e9853b7593ad, 0xe05bb926f513153},
			y: gfP{0x3f4c99f8abaf1a22, 0x66d5f6121f86dc33, 0x8e0a82f68a50abba, 0x819927d1eebd0695},
		},
		z: gfP2{
			x: gfP{0x7cdef49c5477faa, 0x40eb71ffedaa199d, 0xbc896661f17c9b8f, 0x3144462983c38c02},
			y: gfP{0xcd09ee8dd8418013, 0xf8d050d05faa9b11, 0x589e90a555507ee1, 0x58e4ab25f9c49c15},
		},
	},
	y: gfP6{
		x: gfP2{
			x: gfP{0x7e76809b142d020b, 0xd9949d1b2822e995, 0x3de93d974f84b076, 0x144523477028928d},
			y: gfP{0x79952799f9ef4b0, 0x4102c47aa3df01c6, 0xfa82a633c53da2e1, 0x54c3f0392f9f7e0e},
		},
		y: gfP2{
			x: gfP{0xd3432a335533272b, 0xa008fbbdc7d74f4a, 0x68e3c81eb7295ed9, 0x17fe34c21fdecef2},
			y: gfP{0xfb0bc4c0ef6df55f, 0x8bdc585b70bc2120, 0x17d498d2cb720def, 0x2a368248319b899c},
		},
		z: gfP2{
			x: gfP{0xf8487d81cb354c6c, 0x7421be69f1522caa, 0x6940c778b9fb2d54, 0x7da4b04e102bb621},
			y: gfP{0x97b91989993e7be4, 0x8526545356eab684, 0xb050073022eb1892, 0x658b432ad09939c0},
		},
	},
}

var gfP12Inf = &gfP12{
	x: gfP6{
		x: gfP2{
			x: gfP{0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000},
			y: gfP{0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000},
		},
		y: gfP2{
			x: gfP{0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000},
			y: gfP{0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000},
		},
		z: gfP2{
			x: gfP{0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000},
			y: gfP{0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000},
		},
	},
	y: gfP6{
		x: gfP2{
			x: gfP{0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000},
			y: gfP{0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000},
		},
		y: gfP2{
			x: gfP{0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000},
			y: gfP{0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000},
		},
		z: gfP2{
			x: gfP{0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000},
			y: gfP{0xe7a35393a1f76999, 0x11a4772edf4a4a61, 0x559013479e7b23de, 0x704afe1cb55c7806},
		},
	},
}

func (e *gfP12) String() string {
	return "(" + e.x.String() + "," + e.y.String() + ")"
}

func (e *gfP12) Set(a *gfP12) *gfP12 {
	e.x.Set(&a.x)
	e.y.Set(&a.y)
	return e
}

func (e *gfP12) SetZero() *gfP12 {
	e.x.SetZero()
	e.y.SetZero()
	return e
}

func (e *gfP12) SetOne() *gfP12 {
	e.x.SetZero()
	e.y.SetOne()
	return e
}

func (e *gfP12) IsZero() bool {
	return e.x.IsZero() && e.y.IsZero()
}

func (e *gfP12) IsOne() bool {
	return e.x.IsZero() && e.y.IsOne()
}

func (e *gfP12) Conjugate(a *gfP12) *gfP12 {
	e.x.Neg(&a.x)
	e.y.Set(&a.y)
	return e
}

func (e *gfP12) Neg(a *gfP12) *gfP12 {
	e.x.Neg(&a.x)
	e.y.Neg(&a.y)
	return e
}

// Frobenius computes (xω+y)^p = x^p ω·ξ^((p-1)/6) + y^p
func (e *gfP12) Frobenius(a *gfP12) *gfP12 {
	e.x.Frobenius(&a.x)
	e.y.Frobenius(&a.y)
	e.x.MulScalar(&e.x, xiToPMinus1Over6)
	return e
}

// FrobeniusP2 computes (xω+y)^p² = x^p² ω·ξ^((p²-1)/6) + y^p²
func (e *gfP12) FrobeniusP2(a *gfP12) *gfP12 {
	e.x.FrobeniusP2(&a.x)
	e.x.MulGFP(&e.x, xiToPSquaredMinus1Over6)
	e.y.FrobeniusP2(&a.y)
	return e
}

func (e *gfP12) FrobeniusP4(a *gfP12) *gfP12 {
	e.x.FrobeniusP4(&a.x)
	e.x.MulGFP(&e.x, xiToPSquaredMinus1Over3)
	e.y.FrobeniusP4(&a.y)
	return e
}

func (e *gfP12) Add(a, b *gfP12) *gfP12 {
	e.x.Add(&a.x, &b.x)
	e.y.Add(&a.y, &b.y)
	return e
}

func (e *gfP12) Sub(a, b *gfP12) *gfP12 {
	e.x.Sub(&a.x, &b.x)
	e.y.Sub(&a.y, &b.y)
	return e
}

func (e *gfP12) Mul(a, b *gfP12) *gfP12 {
	// Karatsuba multiplication in GF(p¹²) = GF(p⁶)[ω]/(ω²-τ)
	var v0, v1, t0, t1 gfP6
	v0.Mul(&a.y, &b.y)
	v1.Mul(&a.x, &b.x)

	t0.Add(&a.x, &a.y)
	t1.Add(&b.x, &b.y)

	e.x.Mul(&t0, &t1)
	e.x.Sub(&e.x, &v0).Sub(&e.x, &v1)

	v1.MulTau(&v1)
	e.y.Add(&v0, &v1)
	return e
}

func (e *gfP12) MulScalar(b *gfP6) *gfP12 {
	e.x.Mul(&e.x, b)
	e.y.Mul(&e.y, b)
	return e
}

func (e *gfP12) Exp(a *gfP12, power *big.Int) *gfP12 {
	var sum, t gfP12
	sum.SetOne()

	for i := power.BitLen() - 1; i >= 0; i-- {
		t.Square(&sum)
		if power.Bit(i) != 0 {
			sum.Mul(&t, a)
		} else {
			sum = t
		}
	}

	*e = sum
	return e
}

func (e *gfP12) Square(a *gfP12) *gfP12 {
	// Complex squaring algorithm
	var v0, t, ty gfP6
	v0.Mul(&a.x, &a.y)

	t.MulTau(&a.x)
	t.Add(&a.y, &t)
	ty.Add(&a.x, &a.y)
	ty.Mul(&ty, &t).Sub(&ty, &v0)
	t.MulTau(&v0)
	e.y.Sub(&ty, &t)

	e.x.Add(&v0, &v0)
	return e
}

// fp4Square computes (rx + ry*s) = (a + b*s)² where s² = ξ.
func fp4Square(rx, ry, a, b *gfP2) {
	var t0, t1, t2 gfP2
	t0.Square(a)
	t1.Square(b)
	t2.Add(a, b)
	t2.Square(&t2)
	t2.Sub(&t2, &t0).Sub(&t2, &t1)
	t1.MulXi(&t1)
	rx.Add(&t0, &t1)
	*ry = t2
}

// squareCyclotomic sets e = a² for a in the cyclotomic subgroup G_{Φ_6}(GF(p²))
// using Granger-Scott squaring (ePrint 2009/565).
func (e *gfP12) squareCyclotomic(a *gfP12) *gfP12 {
	var a0, a1, b0, b1, c0, c1, t gfP2
	fp4Square(&a0, &a1, &a.y.z, &a.x.y)
	fp4Square(&b0, &b1, &a.x.z, &a.y.x)
	fp4Square(&c0, &c1, &a.y.y, &a.x.x)

	t.Sub(&a0, &a.y.z)
	t.Add(&t, &t)
	e.y.z.Add(&t, &a0)

	t.Add(&a1, &a.x.y)
	t.Add(&t, &t)
	e.x.y.Add(&t, &a1)

	c1.MulXi(&c1)
	t.Add(&c1, &a.x.z)
	t.Add(&t, &t)
	e.x.z.Add(&t, &c1)

	t.Sub(&c0, &a.y.x)
	t.Add(&t, &t)
	e.y.x.Add(&t, &c0)

	t.Sub(&b0, &a.y.y)
	t.Add(&t, &t)
	e.y.y.Add(&t, &b0)

	t.Add(&b1, &a.x.x)
	t.Add(&t, &t)
	e.x.x.Add(&t, &b1)

	return e
}

// expCyclotomicC sets e = a^1868033 for a in the cyclotomic subgroup using
// 1868033 = 2^21 - 2^18 + 2^15 + 2^8 + 1.
func (e *gfP12) expCyclotomicC(a *gfP12) {
	var base, baseInv, res gfP12
	base = *a
	baseInv.Conjugate(&base)

	res = base
	for range 3 {
		res.squareCyclotomic(&res)
	}
	res.Mul(&res, &baseInv)

	for range 3 {
		res.squareCyclotomic(&res)
	}
	res.Mul(&res, &base)

	for range 7 {
		res.squareCyclotomic(&res)
	}
	res.Mul(&res, &base)

	for range 8 {
		res.squareCyclotomic(&res)
	}
	e.Mul(&res, &base)
}

// expCyclotomicU sets e = a^u for a in the cyclotomic subgroup, using u = 1868033³.
func (e *gfP12) expCyclotomicU(a *gfP12) *gfP12 {
	e.expCyclotomicC(a)
	e.expCyclotomicC(e)
	e.expCyclotomicC(e)
	return e
}

func (e *gfP12) Invert(a *gfP12) *gfP12 {
	// See "Implementing cryptographic pairings", M. Scott, section 3.2.
	// ftp://136.206.11.249/pub/crypto/pairings.pdf
	var t1, t2 gfP6

	t1.Square(&a.x)
	t2.Square(&a.y)
	t1.MulTau(&t1).Sub(&t2, &t1)
	t2.Invert(&t1)

	e.x.Neg(&a.x)
	e.y.Set(&a.y)
	e.MulScalar(&t2)
	return e
}

// Clone makes a hard copy of the field
func (e *gfP12) Clone() *gfP12 {
	n := &gfP12{}
	n.x = e.x.Clone()
	n.y = e.y.Clone()

	return n
}
