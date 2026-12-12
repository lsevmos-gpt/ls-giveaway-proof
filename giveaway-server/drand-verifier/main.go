// Verify the League of Entropy default chain beacon selected in the rules.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/drand/drand/v2/crypto"
)

const chainHash = "8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce"
const publicKey = "868f005eb8e6e4ca0a47c8a77ceaa5309a47978a7c71bc5cce96366b5d7a569937c529eeda66c7293784a9402801af31"

type beacon struct {
	Round             uint64 `json:"round"`
	Signature         []byte `json:"-"`
	PreviousSignature []byte `json:"-"`
}

func (b beacon) GetRound() uint64             { return b.Round }
func (b beacon) GetSignature() []byte         { return b.Signature }
func (b beacon) GetPreviousSignature() []byte { return b.PreviousSignature }

type response struct {
	Chain             string `json:"chain"`
	Round             uint64 `json:"round"`
	Randomness        string `json:"randomness"`
	Signature         string `json:"signature"`
	PreviousSignature string `json:"previous_signature"`
}

func verify(r response) error {
	if r.Chain != chainHash || r.Round == 0 {
		return errors.New("unexpected chain or round")
	}
	signature, err := hex.DecodeString(r.Signature)
	if err != nil || len(signature) != 96 {
		return errors.New("invalid signature encoding")
	}
	previous, err := hex.DecodeString(r.PreviousSignature)
	if err != nil || (len(previous) != 96 && !(r.Round == 1 && len(previous) == 32)) {
		return errors.New("invalid previous signature encoding")
	}
	digest := sha256.Sum256(signature)
	if hex.EncodeToString(digest[:]) != r.Randomness {
		return errors.New("randomness is different from the signature digest")
	}
	scheme, err := crypto.GetSchemeByID("pedersen-bls-chained")
	if err != nil {
		return err
	}
	keyBytes, err := hex.DecodeString(publicKey)
	if err != nil {
		return err
	}
	key := scheme.KeyGroup.Point()
	if err = key.UnmarshalBinary(keyBytes); err != nil {
		return err
	}
	return scheme.VerifyBeacon(beacon{r.Round, signature, previous}, key)
}

func main() {
	var data response
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&data); err != nil {
		fmt.Fprintln(os.Stderr, "invalid beacon JSON")
		os.Exit(1)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		fmt.Fprintln(os.Stderr, "unexpected input after beacon JSON")
		os.Exit(1)
	}
	if err := verify(data); err != nil {
		fmt.Fprintln(os.Stderr, "beacon verification failed")
		os.Exit(1)
	}
	fmt.Println("verified")
}
