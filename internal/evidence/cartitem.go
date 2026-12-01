package evidence

import (
	"fmt"
	"strconv"
)

// CartID identifies a cart item within a case. It renders as "F-0007"
// (the F is from when an item was a flag; published rules carry these
// IDs in cart_flags, so the form stays). IDs start at 1; zero means
// unset.
type CartID uint32

func (id CartID) String() string { return fmt.Sprintf("F-%04d", uint32(id)) }

// parseCartID accepts ^F-[0-9]{4,}$ in canonical form only (no extra leading
// zeros), with a value in 1..2^32-1.
func parseCartID(s string) (CartID, error) {
	bad := fmt.Errorf("evidence: invalid cart item id %q", s)
	if len(s) < 6 || s[:2] != "F-" {
		return 0, bad
	}
	for i := 2; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, bad
		}
	}
	n, err := strconv.ParseUint(s[2:], 10, 32)
	if err != nil || n == 0 {
		return 0, bad
	}
	id := CartID(n)
	if id.String() != s {
		return 0, bad
	}
	return id, nil
}

func (id CartID) MarshalText() ([]byte, error) { return []byte(id.String()), nil }

func (id *CartID) UnmarshalText(b []byte) error {
	v, err := parseCartID(string(b))
	if err != nil {
		return err
	}
	*id = v
	return nil
}

// CartItem is one item of a sample's detection cart: a piece of evidence, a
// span of bytes, or both, that the analyst picked as a rule ingredient.
type CartItem struct {
	ID   CartID `json:"id"`
	Key  string `json:"key,omitempty"`  // the evidence key, or "" when only a span is picked
	Span *Span  `json:"span,omitempty"` // the specific location, if any
	Note string `json:"note,omitempty"`
	// Mask is set on a span item the cart writes as disasm-masked hex:
	// the masking level, "operands" or "addresses".
	// A stack string's item has none: the cart masks its instructions
	// itself (cart.FrameMask).
	// "" is plain bytes.
	Mask string `json:"mask,omitempty"`
	// Parts are the stretches of Span a masked item writes, in file
	// order, when it is not all of it: a function's blocks, or the ones
	// marked. What lies between two of them (padding,
	// a block that was not marked, another function's code) is a jump in
	// the pattern, not bytes. Empty: the whole span.
	Parts []Span `json:"parts,omitempty"`
	// Hood names the function neighborhood
	// the item was added to the cart with: "fn <label> @<va>". The items
	// of one neighborhood are one candidate set; "" for an item added on
	// its own.
	Hood string `json:"hood,omitempty"`
}
