//go:build !constantTime

package bn256

import (
	"crypto/rand"
	"testing"

	"go.dedis.ch/kyber/v4/group/mod"
	"go.dedis.ch/kyber/v4/util/random"
	"golang.org/x/crypto/bn256" //nolint:staticcheck // Used as reference implementation in tests.
)

func randomGFP2() *gfP2 {
	return &gfP2{
		x: *togfP(randomGF(rand.Reader)),
		y: *togfP(randomGF(rand.Reader)),
	}
}

func randomGFP6() *gfP6 {
	return &gfP6{
		x: *randomGFP2(),
		y: *randomGFP2(),
		z: *randomGFP2(),
	}
}

func randomGFP12() *gfP12 {
	return &gfP12{
		x: *randomGFP6(),
		y: *randomGFP6(),
	}
}

func TestGFP2Ops(t *testing.T) {
	const rounds = 64

	xi := &gfP2{x: *newGFp(1), y: *newGFp(3)}
	zero := (&gfP2{}).SetZero()
	one := (&gfP2{}).SetOne()

	for range rounds {
		a, b, c := randomGFP2(), randomGFP2(), randomGFP2()

		// Commutativity: a*b == b*a
		ab := (&gfP2{}).Mul(a, b)
		ba := (&gfP2{}).Mul(b, a)
		if *ab != *ba {
			t.Fatalf("gfP2.Mul not commutative: %v != %v", ab, ba)
		}

		// Associativity: (a*b)*c == a*(b*c)
		lhs := (&gfP2{}).Mul(ab, c)
		bc := (&gfP2{}).Mul(b, c)
		rhs := (&gfP2{}).Mul(a, bc)
		if *lhs != *rhs {
			t.Fatalf("gfP2.Mul not associative: %v != %v", lhs, rhs)
		}

		// Distributivity: a*(b+c) == a*b + a*c
		bPlusC := (&gfP2{}).Add(b, c)
		lhs.Mul(a, bPlusC)
		ac := (&gfP2{}).Mul(a, c)
		rhs.Add(ab, ac)
		if *lhs != *rhs {
			t.Fatalf("gfP2.Mul not distributive: %v != %v", lhs, rhs)
		}

		// Identity and zero
		if *(&gfP2{}).Mul(a, one) != *a {
			t.Fatal("gfP2.Mul identity failed")
		}
		if *(&gfP2{}).Mul(a, zero) != *zero {
			t.Fatal("gfP2.Mul zero failed")
		}

		// Square == Mul(a, a)
		sq := (&gfP2{}).Square(a)
		aa := (&gfP2{}).Mul(a, a)
		if *sq != *aa {
			t.Fatalf("gfP2.Square != gfP2.Mul(a,a): %v != %v", sq, aa)
		}

		// MulXi == Mul(a, i+3)
		mxi := (&gfP2{}).MulXi(a)
		axi := (&gfP2{}).Mul(a, xi)
		if *mxi != *axi {
			t.Fatalf("gfP2.MulXi mismatch: %v != %v", mxi, axi)
		}

		// Invert
		if !a.IsZero() {
			inv := (&gfP2{}).Invert(a)
			prod := (&gfP2{}).Mul(a, inv)
			if !prod.IsOne() {
				t.Fatalf("gfP2.Invert failed: got %v", prod)
			}
			// Aliasing Invert: e == a
			aliasInv := a.Clone()
			aliasInv.Invert(&aliasInv)
			if aliasInv != *inv {
				t.Fatalf("gfP2.Invert aliasing e==a failed")
			}
		}

		// Aliasing Mul: e == a
		aliasEA := a.Clone()
		aliasEA.Mul(&aliasEA, b)
		if aliasEA != *ab {
			t.Fatal("gfP2.Mul aliasing e==a failed")
		}

		// Aliasing Mul: e == b
		aliasEB := b.Clone()
		aliasEB.Mul(a, &aliasEB)
		if aliasEB != *ab {
			t.Fatal("gfP2.Mul aliasing e==b failed")
		}

		// Aliasing Mul: e == a == b
		aliasAll := a.Clone()
		aliasAll.Mul(&aliasAll, &aliasAll)
		if aliasAll != *aa {
			t.Fatal("gfP2.Mul aliasing e==a==b failed")
		}

		// Aliasing Square: e == a
		aliasSq := a.Clone()
		aliasSq.Square(&aliasSq)
		if aliasSq != *sq {
			t.Fatal("gfP2.Square aliasing e==a failed")
		}

		// Aliasing MulXi: e == a
		aliasXi := a.Clone()
		aliasXi.MulXi(&aliasXi)
		if aliasXi != *mxi {
			t.Fatal("gfP2.MulXi aliasing e==a failed")
		}
	}
}

func TestGFP6Ops(t *testing.T) {
	const rounds = 64

	zero := (&gfP6{}).SetZero()
	one := (&gfP6{}).SetOne()
	tau := &gfP6{y: *(&gfP2{}).SetOne()}

	for range rounds {
		a, b, c := randomGFP6(), randomGFP6(), randomGFP6()

		// Commutativity
		ab := (&gfP6{}).Mul(a, b)
		ba := (&gfP6{}).Mul(b, a)
		if *ab != *ba {
			t.Fatalf("gfP6.Mul not commutative")
		}

		// Associativity
		lhs := (&gfP6{}).Mul(ab, c)
		bc := (&gfP6{}).Mul(b, c)
		rhs := (&gfP6{}).Mul(a, bc)
		if *lhs != *rhs {
			t.Fatalf("gfP6.Mul not associative")
		}

		// Distributivity
		bPlusC := (&gfP6{}).Add(b, c)
		lhs.Mul(a, bPlusC)
		ac := (&gfP6{}).Mul(a, c)
		rhs.Add(ab, ac)
		if *lhs != *rhs {
			t.Fatalf("gfP6.Mul not distributive")
		}

		// Identity and zero
		if *(&gfP6{}).Mul(a, one) != *a {
			t.Fatal("gfP6.Mul identity failed")
		}
		if *(&gfP6{}).Mul(a, zero) != *zero {
			t.Fatal("gfP6.Mul zero failed")
		}

		// Square == Mul(a, a)
		sq := (&gfP6{}).Square(a)
		aa := (&gfP6{}).Mul(a, a)
		if *sq != *aa {
			t.Fatalf("gfP6.Square != gfP6.Mul(a,a)")
		}

		// MulTau == Mul(a, τ)
		mt := (&gfP6{}).MulTau(a)
		at := (&gfP6{}).Mul(a, tau)
		if *mt != *at {
			t.Fatal("gfP6.MulTau mismatch")
		}

		// mulBy01 == Mul(a, b1*τ + b0)
		b1, b0 := randomGFP2(), randomGFP2()
		sparse := &gfP6{y: *b1, z: *b0}
		wantSparse := (&gfP6{}).Mul(a, sparse)
		gotSparse := (&gfP6{}).mulBy01(a, b1, b0)
		if *gotSparse != *wantSparse {
			t.Fatal("gfP6.mulBy01 mismatch")
		}
		aliasSparse := a.Clone()
		aliasSparse.mulBy01(&aliasSparse, b1, b0)
		if aliasSparse != *wantSparse {
			t.Fatal("gfP6.mulBy01 aliasing e==a failed")
		}

		// Invert
		if !a.IsZero() {
			inv := (&gfP6{}).Invert(a)
			prod := (&gfP6{}).Mul(a, inv)
			if !prod.IsOne() {
				t.Fatal("gfP6.Invert failed")
			}
			aliasInv := a.Clone()
			aliasInv.Invert(&aliasInv)
			if aliasInv != *inv {
				t.Fatal("gfP6.Invert aliasing e==a failed")
			}
		}

		// Aliasing Mul: e == a, e == b, e == a == b
		aliasEA := a.Clone()
		aliasEA.Mul(&aliasEA, b)
		if aliasEA != *ab {
			t.Fatal("gfP6.Mul aliasing e==a failed")
		}

		aliasEB := b.Clone()
		aliasEB.Mul(a, &aliasEB)
		if aliasEB != *ab {
			t.Fatal("gfP6.Mul aliasing e==b failed")
		}

		aliasAll := a.Clone()
		aliasAll.Mul(&aliasAll, &aliasAll)
		if aliasAll != *aa {
			t.Fatal("gfP6.Mul aliasing e==a==b failed")
		}

		// Aliasing Square: e == a
		aliasSq := a.Clone()
		aliasSq.Square(&aliasSq)
		if aliasSq != *sq {
			t.Fatal("gfP6.Square aliasing e==a failed")
		}

		// Aliasing MulTau: e == a
		aliasMt := a.Clone()
		aliasMt.MulTau(&aliasMt)
		if aliasMt != *mt {
			t.Fatal("gfP6.MulTau aliasing e==a failed")
		}
	}
}

func TestGFP12Ops(t *testing.T) {
	const rounds = 32

	zero := (&gfP12{}).SetZero()
	one := (&gfP12{}).SetOne()

	for range rounds {
		a, b, c := randomGFP12(), randomGFP12(), randomGFP12()

		// Commutativity
		ab := (&gfP12{}).Mul(a, b)
		ba := (&gfP12{}).Mul(b, a)
		if *ab != *ba {
			t.Fatal("gfP12.Mul not commutative")
		}

		// Associativity
		lhs := (&gfP12{}).Mul(ab, c)
		bc := (&gfP12{}).Mul(b, c)
		rhs := (&gfP12{}).Mul(a, bc)
		if *lhs != *rhs {
			t.Fatal("gfP12.Mul not associative")
		}

		// Distributivity
		bPlusC := (&gfP12{}).Add(b, c)
		lhs.Mul(a, bPlusC)
		ac := (&gfP12{}).Mul(a, c)
		rhs.Add(ab, ac)
		if *lhs != *rhs {
			t.Fatal("gfP12.Mul not distributive")
		}

		// Identity and zero
		if *(&gfP12{}).Mul(a, one) != *a {
			t.Fatal("gfP12.Mul identity failed")
		}
		if *(&gfP12{}).Mul(a, zero) != *zero {
			t.Fatal("gfP12.Mul zero failed")
		}

		// Square == Mul(a, a)
		sq := (&gfP12{}).Square(a)
		aa := (&gfP12{}).Mul(a, a)
		if *sq != *aa {
			t.Fatal("gfP12.Square != gfP12.Mul(a,a)")
		}

		// Invert
		if !a.IsZero() {
			inv := (&gfP12{}).Invert(a)
			prod := (&gfP12{}).Mul(a, inv)
			if !prod.IsOne() {
				t.Fatal("gfP12.Invert failed")
			}
			aliasInv := a.Clone()
			aliasInv.Invert(aliasInv)
			if *aliasInv != *inv {
				t.Fatal("gfP12.Invert aliasing e==a failed")
			}
		}

		// Aliasing Mul: e == a, e == b, e == a == b
		aliasEA := a.Clone()
		aliasEA.Mul(aliasEA, b)
		if *aliasEA != *ab {
			t.Fatal("gfP12.Mul aliasing e==a failed")
		}

		aliasEB := b.Clone()
		aliasEB.Mul(a, aliasEB)
		if *aliasEB != *ab {
			t.Fatal("gfP12.Mul aliasing e==b failed")
		}

		aliasAll := a.Clone()
		aliasAll.Mul(aliasAll, aliasAll)
		if *aliasAll != *aa {
			t.Fatal("gfP12.Mul aliasing e==a==b failed")
		}

		// Aliasing Square: e == a
		aliasSq := a.Clone()
		aliasSq.Square(aliasSq)
		if *aliasSq != *sq {
			t.Fatal("gfP12.Square aliasing e==a failed")
		}

		// Cyclotomic subgroup projection: t1 = a^((p^6 - 1)(p^2 + 1))
		if !a.IsZero() {
			var cyc, invA, t2 gfP12
			cyc.Conjugate(a)
			invA.Invert(a)
			cyc.Mul(&cyc, &invA)
			t2.FrobeniusP2(&cyc)
			cyc.Mul(&cyc, &t2)

			wantSq := (&gfP12{}).Square(&cyc)
			gotSq := (&gfP12{}).squareCyclotomic(&cyc)
			if *gotSq != *wantSq {
				t.Fatal("gfP12.squareCyclotomic mismatch")
			}

			aliasCycSq := cyc
			aliasCycSq.squareCyclotomic(&aliasCycSq)
			if aliasCycSq != *wantSq {
				t.Fatal("gfP12.squareCyclotomic aliasing e==a failed")
			}

			wantExpU := (&gfP12{}).Exp(&cyc, u)
			gotExpU := (&gfP12{}).expCyclotomicU(&cyc)
			if *gotExpU != *wantExpU {
				t.Fatal("gfP12.expCyclotomicU mismatch")
			}

			aliasExpU := cyc
			aliasExpU.expCyclotomicU(&aliasExpU)
			if aliasExpU != *wantExpU {
				t.Fatal("gfP12.expCyclotomicU aliasing e==a failed")
			}
		}
	}

	// Verify finalExponentiation aliasing (ret == in)
	sample := randomGFP12()
	var feOut, feAlias gfP12
	finalExponentiation(&feOut, sample)
	feAlias = *sample
	finalExponentiation(&feAlias, &feAlias)
	if feAlias != feOut {
		t.Fatal("finalExponentiation aliasing ret==in failed")
	}
}

func TestPairingMatchesReference(t *testing.T) {
	suite := NewSuite()
	for range 16 {
		sa := suite.G1().Scalar().Pick(random.New())
		sb := suite.G2().Scalar().Pick(random.New())
		p1 := suite.G1().Point().Mul(sa, nil)
		p2 := suite.G2().Point().Mul(sb, nil)

		got, err := suite.Pair(p1, p2).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}

		refG1 := new(bn256.G1).ScalarBaseMult(&sa.(*mod.Int).V.Int)
		refG2 := new(bn256.G2).ScalarBaseMult(&sb.(*mod.Int).V.Int)
		want := bn256.Pair(refG1, refG2).Marshal()

		if string(got) != string(want) {
			t.Fatal("Pair output does not match reference bn256.Pair")
		}
	}

	// Edge cases: infinity in G1, G2, or both must yield GT identity.
	g1Base := suite.G1().Point().Base()
	g2Base := suite.G2().Point().Base()
	g1Null := suite.G1().Point().Null()
	g2Null := suite.G2().Point().Null()
	gtNull := suite.GT().Point().Null()
	if !suite.Pair(g1Null, g2Base).Equal(gtNull) {
		t.Fatal("Pair(0, G2) != 1")
	}
	if !suite.Pair(g1Base, g2Null).Equal(gtNull) {
		t.Fatal("Pair(G1, 0) != 1")
	}
	if !suite.Pair(g1Null, g2Null).Equal(gtNull) {
		t.Fatal("Pair(0, 0) != 1")
	}
}

func BenchmarkPairing(b *testing.B) {
	suite := NewSuite()
	sa := suite.G1().Scalar().SetInt64(123456789)
	sb := suite.G2().Scalar().SetInt64(987654321)
	p1 := suite.G1().Point().Mul(sa, nil)
	p2 := suite.G2().Point().Mul(sb, nil)
	b.ResetTimer()
	for range b.N {
		suite.Pair(p1, p2)
	}
}

func BenchmarkGFP2Mul(b *testing.B) {
	x := gfP12Gen.x.x
	y := gfP12Gen.y.x
	var out gfP2
	b.ResetTimer()
	for range b.N {
		out.Mul(&x, &y)
	}
}

func BenchmarkGFP2Square(b *testing.B) {
	x := gfP12Gen.x.x
	var out gfP2
	b.ResetTimer()
	for range b.N {
		out.Square(&x)
	}
}

func BenchmarkGFP6Mul(b *testing.B) {
	x := gfP12Gen.x
	y := gfP12Gen.y
	var out gfP6
	b.ResetTimer()
	for range b.N {
		out.Mul(&x, &y)
	}
}

func BenchmarkGFP6Square(b *testing.B) {
	x := gfP12Gen.x
	var out gfP6
	b.ResetTimer()
	for range b.N {
		out.Square(&x)
	}
}

func BenchmarkGFP12Mul(b *testing.B) {
	x := *gfP12Gen
	var y gfP12
	y.Square(&x)
	var out gfP12
	b.ResetTimer()
	for range b.N {
		out.Mul(&x, &y)
	}
}

func BenchmarkGFP12Square(b *testing.B) {
	x := *gfP12Gen
	var out gfP12
	b.ResetTimer()
	for range b.N {
		out.Square(&x)
	}
}

func BenchmarkG1ScalarMult(b *testing.B) {
	s := mod.NewInt64(6518589491078791937, OrderMod)
	var out curvePoint
	b.ResetTimer()
	for range b.N {
		out.Mul(curveGen, &s.V)
	}
}
