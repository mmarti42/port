package policyevaluator

import "math"

// roundRhinoFloat16 follows NativeMath.f16round in the pinned Rhino 1.9.1.
// The input remains binary64 until rounding, including values next to a tie.
func roundRhinoFloat16(value float64) float64 {
	magnitude := math.Abs(value)
	if magnitude == 0 || math.IsNaN(value) {
		return value
	}
	if magnitude >= 65520 {
		return math.Copysign(math.Inf(1), value)
	}
	var rounded float64
	switch {
	case magnitude < 0x1p-15:
		rounded = math.Ldexp(math.RoundToEven(math.Ldexp(magnitude, 24)), -24)
	case magnitude < 0x1p-14:
		// Rhino sends this binary64 exponent to handleNormalF16 with
		// exponent zero. It reconstructs the low ten significand bits
		// as a subnormal, with two special cases at the upper boundary.
		units := math.Ldexp(magnitude, 25)
		switch {
		case math.Floor(units) == 2046:
			rounded = 1023 * 0x1p-24
		case units == 2047:
			rounded = 0x1p-14
		default:
			rounded = math.Ldexp(math.RoundToEven(units)-1024, -24)
		}
	default:
		spacing := math.Ilogb(magnitude) - 10
		rounded = math.Ldexp(math.RoundToEven(math.Ldexp(magnitude, -spacing)), spacing)
	}
	return math.Copysign(rounded, value)
}
