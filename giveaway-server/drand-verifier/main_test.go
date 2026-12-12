package main

import "testing"

// Published default-chain round 100 from the League of Entropy relay.
var historical = response{
	Chain:             chainHash,
	Round:             100,
	Randomness:        "4bd45652d69c2060e3efcba3a6c0aab35c9ae521b98b13db5aa4e755910e89de",
	Signature:         "82505eaf90b79cb29fcec0821c57885fca7117993b1548b9b62ff04178348557604733e1f84da11768ebbbbd1cb776d606fde563803a6d1718055d02c1380243505c402e44d6d3d10e81be8caf21eb9a2053d95188e40ed5db2992984ffb6605",
	PreviousSignature: "ad5bdfa80eedfd60f7a66249378e20a647bffc649b0858219f6394f241e3c0a7815c5d4647a02180b0f0e1f5925624d21859dcfa86c916a27abf084eba15b965297c2a57398bbe3015eb388b0e649eee72eba72e1386fcc551dff81de3651f12",
}

func TestHistoricalBeacon(t *testing.T) {
	if err := verify(historical); err != nil {
		t.Fatal(err)
	}
}

func TestWrongRoundAndPreviousSignature(t *testing.T) {
	wrongRound := historical
	wrongRound.Round++
	wrongPrevious := historical
	wrongPrevious.PreviousSignature = "0d" + wrongPrevious.PreviousSignature[2:]
	for _, data := range []response{wrongRound, wrongPrevious} {
		if err := verify(data); err == nil {
			t.Fatal("an altered beacon was accepted")
		}
	}
}
