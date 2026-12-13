//go:build !constantTime

package bn256

func lineFunctionAdd(r, p *twistPoint, q *curvePoint, r2, a, b, c *gfP2, rOut *twistPoint) {
	// See the mixed addition algorithm from "Faster Computation of the
	// Tate Pairing", http://arxiv.org/pdf/0904.0854v3.pdf
	var B, D, H, I, E, J, L1, V, t, t2 gfP2
	B.Mul(&p.x, &r.t)

	D.Add(&p.y, &r.z)
	D.Square(&D).Sub(&D, r2).Sub(&D, &r.t).Mul(&D, &r.t)

	H.Sub(&B, &r.x)
	I.Square(&H)

	E.Add(&I, &I)
	E.Add(&E, &E)

	J.Mul(&H, &E)

	L1.Sub(&D, &r.y)
	L1.Sub(&L1, &r.y)

	V.Mul(&r.x, &E)

	rOut.x.Square(&L1).Sub(&rOut.x, &J).Sub(&rOut.x, &V).Sub(&rOut.x, &V)

	rOut.z.Add(&r.z, &H).Square(&rOut.z).Sub(&rOut.z, &r.t).Sub(&rOut.z, &I)

	t.Sub(&V, &rOut.x)
	t.Mul(&t, &L1)
	t2.Mul(&r.y, &J)
	t2.Add(&t2, &t2)
	rOut.y.Sub(&t, &t2)

	rOut.t.Square(&rOut.z)

	t.Add(&p.y, &rOut.z).Square(&t).Sub(&t, r2).Sub(&t, &rOut.t)

	t2.Mul(&L1, &p.x)
	t2.Add(&t2, &t2)
	a.Sub(&t2, &t)

	c.MulScalar(&rOut.z, &q.y)
	c.Add(c, c)

	b.Neg(&L1)
	b.MulScalar(b, &q.x).Add(b, b)
}

func lineFunctionDouble(r *twistPoint, q *curvePoint, a, b, c *gfP2, rOut *twistPoint) {
	// See the doubling algorithm for a=0 from "Faster Computation of the
	// Tate Pairing", http://arxiv.org/pdf/0904.0854v3.pdf
	var A, B, C, D, E, G, t gfP2
	A.Square(&r.x)
	B.Square(&r.y)
	C.Square(&B)

	D.Add(&r.x, &B)
	D.Square(&D).Sub(&D, &A).Sub(&D, &C).Add(&D, &D)

	E.Add(&A, &A)
	E.Add(&E, &A)

	G.Square(&E)

	rOut.x.Sub(&G, &D).Sub(&rOut.x, &D)

	rOut.z.Add(&r.y, &r.z).Square(&rOut.z).Sub(&rOut.z, &B).Sub(&rOut.z, &r.t)

	rOut.y.Sub(&D, &rOut.x).Mul(&rOut.y, &E)
	t.Add(&C, &C)
	t.Add(&t, &t).Add(&t, &t)
	rOut.y.Sub(&rOut.y, &t)

	rOut.t.Square(&rOut.z)

	t.Mul(&E, &r.t).Add(&t, &t)
	b.Neg(&t)
	b.MulScalar(b, &q.x)

	a.Add(&r.x, &E)
	a.Square(a).Sub(a, &A).Sub(a, &G)
	t.Add(&B, &B).Add(&t, &t)
	a.Sub(a, &t)

	c.Mul(&rOut.z, &r.t)
	c.Add(c, c).MulScalar(c, &q.y)
}

func mulLine(ret *gfP12, a, b, c *gfP2) {
	var a2, t3 gfP6
	var t gfP2
	a2.mulBy01(&ret.x, a, b)
	t3.MulScalar(&ret.y, c)

	t.Add(b, c)
	ret.x.Add(&ret.x, &ret.y)
	ret.y = t3

	ret.x.mulBy01(&ret.x, a, &t)
	ret.x.Sub(&ret.x, &a2).Sub(&ret.x, &ret.y)
	a2.MulTau(&a2)
	ret.y.Add(&ret.y, &a2)
}

// sixuPlus2NAF is 6u+2 in non-adjacent form.
var sixuPlus2NAF = []int8{
	0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, -1, 0, 1, 0,
	1, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, -1, 0, 1, 0, 0, 0, 1, 0, -1,
	0, 0, 0, -1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, -1, 0, -1, 0, 0, 0,
	0, 1, 0, 0, 0, 1,
}

// miller implements the Miller loop for calculating the Optimal Ate pairing.
// See algorithm 1 from http://cryptojedi.org/papers/dclxvi-20100714.pdf
func miller(ret *gfP12, q *twistPoint, p *curvePoint) {
	ret.SetOne()

	var aAffine, minusA, rBuf0, rBuf1, q1, minusQ2 twistPoint
	var bAffine curvePoint
	var r2, a, b, c gfP2

	aAffine.Set(q)
	aAffine.MakeAffine()

	bAffine.Set(p)
	bAffine.MakeAffine()

	minusA.Neg(&aAffine)

	r := &rBuf0
	newR := &rBuf1
	r.Set(&aAffine)

	r2.Square(&aAffine.y)

	for i := len(sixuPlus2NAF) - 1; i > 0; i-- {
		lineFunctionDouble(r, &bAffine, &a, &b, &c, newR)
		if i != len(sixuPlus2NAF)-1 {
			ret.Square(ret)
		}

		mulLine(ret, &a, &b, &c)
		r, newR = newR, r

		switch sixuPlus2NAF[i-1] {
		case 1:
			lineFunctionAdd(r, &aAffine, &bAffine, &r2, &a, &b, &c, newR)
		case -1:
			lineFunctionAdd(r, &minusA, &bAffine, &r2, &a, &b, &c, newR)
		default:
			continue
		}

		mulLine(ret, &a, &b, &c)
		r, newR = newR, r
	}

	// In order to calculate Q1 we have to convert q from the sextic twist
	// to the full GF(p^12) group, apply the Frobenius there, and convert
	// back.
	//
	// The twist isomorphism is (x', y') -> (xω², yω³). If we consider just
	// x for a moment, then after applying the Frobenius, we have x̄ω^(2p)
	// where x̄ is the conjugate of x. If we are going to apply the inverse
	// isomorphism we need a value with a single coefficient of ω² so we
	// rewrite this as x̄ω^(2p-2)ω². ξ⁶ = ω and, due to the construction of
	// p, 2p-2 is a multiple of six. Therefore we can rewrite as
	// x̄ξ^((p-1)/3)ω² and applying the inverse isomorphism eliminates the
	// ω².
	//
	// A similar argument can be made for the y value.

	q1.x.Conjugate(&aAffine.x).Mul(&q1.x, xiToPMinus1Over3)
	q1.y.Conjugate(&aAffine.y).Mul(&q1.y, xiToPMinus1Over2)
	q1.z.SetOne()
	q1.t.SetOne()

	// For Q2 we are applying the p² Frobenius. The two conjugations cancel
	// out and we are left only with the factors from the isomorphism. In
	// the case of x, we end up with a pure number which is why
	// xiToPSquaredMinus1Over3 is ∈ GF(p). With y we get a factor of -1. We
	// ignore this to end up with -Q2.

	minusQ2.x.MulScalar(&aAffine.x, xiToPSquaredMinus1Over3)
	minusQ2.y.Set(&aAffine.y)
	minusQ2.z.SetOne()
	minusQ2.t.SetOne()

	r2.Square(&q1.y)
	lineFunctionAdd(r, &q1, &bAffine, &r2, &a, &b, &c, newR)
	mulLine(ret, &a, &b, &c)
	r, newR = newR, r

	r2.Square(&minusQ2.y)
	lineFunctionAdd(r, &minusQ2, &bAffine, &r2, &a, &b, &c, newR)
	mulLine(ret, &a, &b, &c)
}

// finalExponentiation computes the (p¹²-1)/Order-th power of an element of
// GF(p¹²) to obtain an element of GT (steps 13-15 of algorithm 1 from
// http://cryptojedi.org/papers/dclxvi-20100714.pdf)
func finalExponentiation(ret, in *gfP12) {
	var t0, t1, t2, fp, fp2, fp3, fu, fu2, fu3 gfP12
	var y0, y1, y2, y3, y4, y5, y6 gfP12

	// This is the p^6-Frobenius
	t1.x.Neg(&in.x)
	t1.y.Set(&in.y)

	t0.Invert(in)
	t1.Mul(&t1, &t0)

	t2.FrobeniusP2(&t1)
	t1.Mul(&t1, &t2)

	fp.Frobenius(&t1)
	fp2.FrobeniusP2(&t1)
	fp3.Frobenius(&fp2)

	fu.expCyclotomicU(&t1)
	fu2.expCyclotomicU(&fu)
	fu3.expCyclotomicU(&fu2)

	y3.Frobenius(&fu)
	t0.Frobenius(&fu2) // fu2p
	t2.Frobenius(&fu3) // fu3p
	y2.FrobeniusP2(&fu2)

	y0.Mul(&fp, &fp2).Mul(&y0, &fp3)

	y1.Conjugate(&t1)
	y5.Conjugate(&fu2)
	y3.Conjugate(&y3)
	y4.Mul(&fu, &t0)
	y4.Conjugate(&y4)

	y6.Mul(&fu3, &t2)
	y6.Conjugate(&y6)

	t0.squareCyclotomic(&y6)
	t0.Mul(&t0, &y4).Mul(&t0, &y5)
	t1.Mul(&y3, &y5).Mul(&t1, &t0)
	t0.Mul(&t0, &y2)
	t1.squareCyclotomic(&t1).Mul(&t1, &t0).squareCyclotomic(&t1)
	t0.Mul(&t1, &y1)
	t1.Mul(&t1, &y0)
	t0.squareCyclotomic(&t0).Mul(&t0, &t1)

	*ret = t0
}

func optimalAte(ret *gfP12, a *twistPoint, b *curvePoint) {
	var e gfP12
	miller(&e, a, b)
	finalExponentiation(ret, &e)

	if a.IsInfinity() || b.IsInfinity() {
		ret.SetOne()
	}
}
