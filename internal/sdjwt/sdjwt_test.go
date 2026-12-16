package sdjwt_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jwk"
	"go-auth/internal/jws"
	"go-auth/internal/sdjwt"
)

func mustECKey(t *testing.T) (*ecdsa.PrivateKey, jwk.Key) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}
	pub, err := jwk.FromECDSAPublic(&priv.PublicKey, "holder-1", jwa.ES256.Name(), "sig")
	if err != nil {
		t.Fatalf("from ecdsa public: %v", err)
	}
	return priv, pub
}

func issuerVerifyOpts(pub any) jws.VerifyOptions {
	return jws.VerifyOptions{
		KeyFunc:    jws.StaticKey(pub),
		Algorithms: jwa.DefaultRegistry(),
		Allowed:    []string{jwa.ES256.Name()},
	}
}

func TestIssuePresentVerify_SelectiveDisclosure(t *testing.T) {
	t.Parallel()

	issuerKey, _ := mustECKey(t)

	issued, err := sdjwt.Issue(sdjwt.IssueOptions{
		Header:     jws.Header{Type: "sd+jwt"},
		Algorithm:  jwa.ES256,
		SigningKey: issuerKey,
		PlainClaims: map[string]any{
			"iss": "https://issuer.example.com",
			"sub": "user-123",
		},
		DisclosableClaims: map[string]any{
			"given_name":  "Alice",
			"family_name": "Smith",
			"email":       "alice@example.com",
		},
		DecoyCount: 2,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if len(issued.Disclosures) != 3 {
		t.Fatalf("expected 3 disclosures, got %d", len(issued.Disclosures))
	}

	t.Run("full disclosure", func(t *testing.T) {
		t.Parallel()
		verified, err := sdjwt.Verify(issued.Token.Serialize(), sdjwt.VerifyOptions{
			IssuerVerify: issuerVerifyOpts(&issuerKey.PublicKey),
		})
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if verified.Claims["iss"] != "https://issuer.example.com" ||
			verified.Claims["given_name"] != "Alice" ||
			verified.Claims["family_name"] != "Smith" ||
			verified.Claims["email"] != "alice@example.com" {
			t.Fatalf("unexpected claims: %#v", verified.Claims)
		}
		if _, hasSD := verified.Claims[sdjwt.ClaimSD]; hasSD {
			t.Fatalf("_sd should be removed from verified claims")
		}
		if _, hasAlg := verified.Claims[sdjwt.ClaimSDAlg]; hasAlg {
			t.Fatalf("_sd_alg should be removed from verified claims")
		}
	})

	t.Run("partial disclosure hides undisclosed claims", func(t *testing.T) {
		t.Parallel()
		pres, err := sdjwt.PresentByClaimNames(issued, []string{"given_name"}, nil)
		if err != nil {
			t.Fatalf("PresentByClaimNames: %v", err)
		}
		verified, err := sdjwt.Verify(pres.Serialize(), sdjwt.VerifyOptions{
			IssuerVerify: issuerVerifyOpts(&issuerKey.PublicKey),
		})
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if verified.Claims["given_name"] != "Alice" {
			t.Fatalf("expected given_name=Alice, got %v", verified.Claims["given_name"])
		}
		if _, ok := verified.Claims["family_name"]; ok {
			t.Fatalf("family_name should not be disclosed")
		}
		if _, ok := verified.Claims["email"]; ok {
			t.Fatalf("email should not be disclosed")
		}
	})

	t.Run("zero disclosures", func(t *testing.T) {
		t.Parallel()
		pres, err := sdjwt.Present(issued.Token.IssuerJWT, nil, nil)
		if err != nil {
			t.Fatalf("Present: %v", err)
		}
		if !strings.HasSuffix(pres.Serialize(), "~") {
			t.Fatalf("expected trailing ~ without KB-JWT, got %q", pres.Serialize())
		}
		verified, err := sdjwt.Verify(pres.Serialize(), sdjwt.VerifyOptions{
			IssuerVerify: issuerVerifyOpts(&issuerKey.PublicKey),
		})
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if verified.Claims["sub"] != "user-123" {
			t.Fatalf("expected sub=user-123, got %v", verified.Claims["sub"])
		}
		if _, ok := verified.Claims["given_name"]; ok {
			t.Fatalf("given_name should not be disclosed")
		}
	})
}

func TestHashAlgorithms(t *testing.T) {
	t.Parallel()

	issuerKey, _ := mustECKey(t)

	cases := []struct {
		name      string
		hashAlg   string
		omitSDAlg bool
	}{
		{name: "sha-256 explicit", hashAlg: sdjwt.HashAlgSHA256},
		{name: "sha-256 omitted default", hashAlg: sdjwt.HashAlgSHA256, omitSDAlg: true},
		{name: "sha-384", hashAlg: sdjwt.HashAlgSHA384},
		{name: "sha-512", hashAlg: sdjwt.HashAlgSHA512},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			issued, err := sdjwt.Issue(sdjwt.IssueOptions{
				Algorithm:         jwa.ES256,
				SigningKey:        issuerKey,
				HashAlg:           tc.hashAlg,
				OmitSDAlg:         tc.omitSDAlg,
				DisclosableClaims: map[string]any{"role": "admin"},
			})
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			verified, err := sdjwt.Verify(issued.Token.Serialize(), sdjwt.VerifyOptions{
				IssuerVerify: issuerVerifyOpts(&issuerKey.PublicKey),
			})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if verified.Claims["role"] != "admin" {
				t.Fatalf("expected role=admin, got %v", verified.Claims["role"])
			}
		})
	}

	t.Run("unsupported hash algorithm rejected", func(t *testing.T) {
		t.Parallel()
		_, err := sdjwt.Issue(sdjwt.IssueOptions{
			Algorithm:  jwa.ES256,
			SigningKey: issuerKey,
			HashAlg:    "md5",
		})
		if !errors.Is(err, sdjwt.ErrUnsupportedHashAlg) {
			t.Fatalf("expected ErrUnsupportedHashAlg, got %v", err)
		}
	})
}

func TestNestedAndArrayDisclosures(t *testing.T) {
	t.Parallel()

	issuerKey, _ := mustECKey(t)

	issued, err := sdjwt.Issue(sdjwt.IssueOptions{
		Algorithm:  jwa.ES256,
		SigningKey: issuerKey,
		PlainClaims: map[string]any{
			"nationalities": []any{
				"US",
				sdjwt.SDArrayElement{Value: "DE"},
				sdjwt.SDArrayElement{Value: "NL"},
			},
		},
		DisclosableClaims: map[string]any{
			"address": sdjwt.SDObject{
				Plain: map[string]any{"country": "NL"},
				Disclosable: map[string]any{
					"street_address": "123 Main St",
					"locality":       "Amsterdam",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Verify full disclosure first.
	full, err := sdjwt.Verify(issued.Token.Serialize(), sdjwt.VerifyOptions{
		IssuerVerify: issuerVerifyOpts(&issuerKey.PublicKey),
	})
	if err != nil {
		t.Fatalf("Verify full: %v", err)
	}
	nats, ok := full.Claims["nationalities"].([]any)
	if !ok || len(nats) != 3 || nats[0] != "US" || nats[1] != "DE" || nats[2] != "NL" {
		t.Fatalf("unexpected nationalities: %#v", full.Claims["nationalities"])
	}
	addr, ok := full.Claims["address"].(map[string]any)
	if !ok || addr["country"] != "NL" || addr["street_address"] != "123 Main St" || addr["locality"] != "Amsterdam" {
		t.Fatalf("unexpected address: %#v", full.Claims["address"])
	}

	// Selectively disclose only "DE" from nationalities and "address" + "locality" (omitting "NL" and "street_address").
	var selected []string
	for _, d := range issued.Disclosures {
		if d.IsArrayElement && d.Value == "DE" {
			selected = append(selected, d.Encoded)
		}
		if !d.IsArrayElement && (d.ClaimName == "address" || d.ClaimName == "locality") {
			selected = append(selected, d.Encoded)
		}
	}
	pres, err := sdjwt.Present(issued.Token.IssuerJWT, selected, nil)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}
	partial, err := sdjwt.Verify(pres.Serialize(), sdjwt.VerifyOptions{
		IssuerVerify: issuerVerifyOpts(&issuerKey.PublicKey),
	})
	if err != nil {
		t.Fatalf("Verify partial: %v", err)
	}
	partialNats := partial.Claims["nationalities"].([]any)
	if len(partialNats) != 2 || partialNats[0] != "US" || partialNats[1] != "DE" {
		t.Fatalf("unexpected partial nationalities: %#v", partialNats)
	}
	partialAddr := partial.Claims["address"].(map[string]any)
	if partialAddr["country"] != "NL" || partialAddr["locality"] != "Amsterdam" {
		t.Fatalf("unexpected partial address: %#v", partialAddr)
	}
	if _, hasStreet := partialAddr["street_address"]; hasStreet {
		t.Fatalf("street_address should not be disclosed")
	}
}

func TestKeyBinding(t *testing.T) {
	t.Parallel()

	issuerKey, _ := mustECKey(t)
	holderKey, holderJWK := mustECKey(t)
	otherKey, _ := mustECKey(t)
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	issued, err := sdjwt.Issue(sdjwt.IssueOptions{
		Algorithm:         jwa.ES256,
		SigningKey:        issuerKey,
		PlainClaims:       map[string]any{"iss": "https://issuer.example.com"},
		DisclosableClaims: map[string]any{"email": "alice@example.com", "phone": "+1234567890"},
		HolderKey:         &holderJWK,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	pres, err := sdjwt.PresentByClaimNames(issued, []string{"email"}, &sdjwt.KeyBindingOptions{
		Algorithm:  jwa.ES256,
		SigningKey: holderKey,
		Audience:   "https://verifier.example.com",
		Nonce:      "nonce-xyz",
		IssuedAt:   now,
	})
	if err != nil {
		t.Fatalf("PresentByClaimNames: %v", err)
	}

	baseVerifyOpts := func() sdjwt.VerifyOptions {
		return sdjwt.VerifyOptions{
			IssuerVerify:         issuerVerifyOpts(&issuerKey.PublicKey),
			RequireKeyBinding:    true,
			KeyBindingAlgorithms: jwa.DefaultRegistry(),
			KeyBindingAllowed:    []string{jwa.ES256.Name()},
			ExpectedAudience:     "https://verifier.example.com",
			ExpectedNonce:        "nonce-xyz",
			MaxKeyBindingAge:     5 * time.Minute,
			Now:                  func() time.Time { return now.Add(30 * time.Second) },
		}
	}

	t.Run("valid SD-JWT+KB", func(t *testing.T) {
		t.Parallel()
		verified, err := sdjwt.Verify(pres.Serialize(), baseVerifyOpts())
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if !verified.KeyBindingVerified {
			t.Fatalf("expected KeyBindingVerified=true")
		}
		if verified.Claims["email"] != "alice@example.com" {
			t.Fatalf("expected email disclosed, got %v", verified.Claims["email"])
		}
		if _, ok := verified.Claims["phone"]; ok {
			t.Fatalf("phone should not be disclosed")
		}
	})

	t.Run("missing KB-JWT when required", func(t *testing.T) {
		t.Parallel()
		noKB, _ := sdjwt.PresentByClaimNames(issued, []string{"email"}, nil)
		_, err := sdjwt.Verify(noKB.Serialize(), baseVerifyOpts())
		if !errors.Is(err, sdjwt.ErrKeyBindingRequired) {
			t.Fatalf("expected ErrKeyBindingRequired, got %v", err)
		}
	})

	t.Run("wrong audience rejected", func(t *testing.T) {
		t.Parallel()
		opts := baseVerifyOpts()
		opts.ExpectedAudience = "https://other-verifier.example.com"
		_, err := sdjwt.Verify(pres.Serialize(), opts)
		if !errors.Is(err, sdjwt.ErrInvalidKeyBinding) {
			t.Fatalf("expected ErrInvalidKeyBinding, got %v", err)
		}
	})

	t.Run("wrong nonce rejected", func(t *testing.T) {
		t.Parallel()
		opts := baseVerifyOpts()
		opts.ExpectedNonce = "different-nonce"
		_, err := sdjwt.Verify(pres.Serialize(), opts)
		if !errors.Is(err, sdjwt.ErrInvalidKeyBinding) {
			t.Fatalf("expected ErrInvalidKeyBinding, got %v", err)
		}
	})

	t.Run("expired KB-JWT rejected", func(t *testing.T) {
		t.Parallel()
		opts := baseVerifyOpts()
		opts.Now = func() time.Time { return now.Add(10 * time.Minute) }
		_, err := sdjwt.Verify(pres.Serialize(), opts)
		if !errors.Is(err, sdjwt.ErrInvalidKeyBinding) {
			t.Fatalf("expected ErrInvalidKeyBinding, got %v", err)
		}
	})

	t.Run("sd_hash mismatch when disclosure removed after signing KB-JWT", func(t *testing.T) {
		t.Parallel()
		tampered := &sdjwt.SDJWT{
			IssuerJWT:     pres.IssuerJWT,
			Disclosures:   nil, // dropped disclosure after KB-JWT was signed
			KeyBindingJWT: pres.KeyBindingJWT,
		}
		_, err := sdjwt.Verify(tampered.Serialize(), baseVerifyOpts())
		if !errors.Is(err, sdjwt.ErrInvalidKeyBinding) {
			t.Fatalf("expected ErrInvalidKeyBinding, got %v", err)
		}
	})

	t.Run("wrong holder signing key rejected", func(t *testing.T) {
		t.Parallel()
		badPres, err := sdjwt.PresentByClaimNames(issued, []string{"email"}, &sdjwt.KeyBindingOptions{
			Algorithm:  jwa.ES256,
			SigningKey: otherKey,
			Audience:   "https://verifier.example.com",
			Nonce:      "nonce-xyz",
			IssuedAt:   now,
		})
		if err != nil {
			t.Fatalf("PresentByClaimNames: %v", err)
		}
		_, err = sdjwt.Verify(badPres.Serialize(), baseVerifyOpts())
		if !errors.Is(err, sdjwt.ErrInvalidKeyBinding) {
			t.Fatalf("expected ErrInvalidKeyBinding, got %v", err)
		}
	})
}

func TestSecurityAndErrorCases(t *testing.T) {
	t.Parallel()

	issuerKey, _ := mustECKey(t)
	otherKey, _ := mustECKey(t)

	issued, err := sdjwt.Issue(sdjwt.IssueOptions{
		Algorithm:         jwa.ES256,
		SigningKey:        issuerKey,
		PlainClaims:       map[string]any{"iss": "https://issuer.example.com"},
		DisclosableClaims: map[string]any{"email": "alice@example.com"},
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	t.Run("invalid issuer signature rejected", func(t *testing.T) {
		t.Parallel()
		_, err := sdjwt.Verify(issued.Token.Serialize(), sdjwt.VerifyOptions{
			IssuerVerify: issuerVerifyOpts(&otherKey.PublicKey),
		})
		if err == nil {
			t.Fatalf("expected signature verification error")
		}
	})

	t.Run("unused disclosure rejected", func(t *testing.T) {
		t.Parallel()
		extra, err := sdjwt.NewDisclosure(sdjwt.HashAlgSHA256, "admin", true)
		if err != nil {
			t.Fatalf("NewDisclosure: %v", err)
		}
		tampered := &sdjwt.SDJWT{
			IssuerJWT:   issued.Token.IssuerJWT,
			Disclosures: append(append([]string{}, issued.Token.Disclosures...), extra.Encoded),
		}
		_, err = sdjwt.Verify(tampered.Serialize(), sdjwt.VerifyOptions{
			IssuerVerify: issuerVerifyOpts(&issuerKey.PublicKey),
		})
		if !errors.Is(err, sdjwt.ErrUnusedDisclosure) {
			t.Fatalf("expected ErrUnusedDisclosure, got %v", err)
		}
	})

	t.Run("duplicate disclosure rejected", func(t *testing.T) {
		t.Parallel()
		dup := &sdjwt.SDJWT{
			IssuerJWT:   issued.Token.IssuerJWT,
			Disclosures: []string{issued.Token.Disclosures[0], issued.Token.Disclosures[0]},
		}
		_, err := sdjwt.Verify(dup.Serialize(), sdjwt.VerifyOptions{
			IssuerVerify: issuerVerifyOpts(&issuerKey.PublicKey),
		})
		if !errors.Is(err, sdjwt.ErrDuplicateDigest) {
			t.Fatalf("expected ErrDuplicateDigest, got %v", err)
		}
	})

	t.Run("reserved claim name rejected on issuance", func(t *testing.T) {
		t.Parallel()
		_, err := sdjwt.NewDisclosure(sdjwt.HashAlgSHA256, "_sd", "bad")
		if !errors.Is(err, sdjwt.ErrInvalidDisclosure) {
			t.Fatalf("expected ErrInvalidDisclosure, got %v", err)
		}
		_, err = sdjwt.NewDisclosure(sdjwt.HashAlgSHA256, "...", "bad")
		if !errors.Is(err, sdjwt.ErrInvalidDisclosure) {
			t.Fatalf("expected ErrInvalidDisclosure, got %v", err)
		}
	})

	t.Run("claim collision rejected on issuance", func(t *testing.T) {
		t.Parallel()
		_, err := sdjwt.Issue(sdjwt.IssueOptions{
			Algorithm:         jwa.ES256,
			SigningKey:        issuerKey,
			PlainClaims:       map[string]any{"email": "plain@example.com"},
			DisclosableClaims: map[string]any{"email": "sd@example.com"},
		})
		if !errors.Is(err, sdjwt.ErrClaimCollision) {
			t.Fatalf("expected ErrClaimCollision, got %v", err)
		}
	})

	t.Run("array disclosure referenced from _sd rejected", func(t *testing.T) {
		t.Parallel()
		arrD, err := sdjwt.NewArrayDisclosure(sdjwt.HashAlgSHA256, "val")
		if err != nil {
			t.Fatalf("NewArrayDisclosure: %v", err)
		}
		payload, _ := json.Marshal(map[string]any{
			sdjwt.ClaimSD: []string{arrD.Digest},
		})
		tok, err := jws.Sign(jws.Header{}, payload, jwa.ES256, issuerKey)
		if err != nil {
			t.Fatalf("jws.Sign: %v", err)
		}
		compact := (&sdjwt.SDJWT{IssuerJWT: tok, Disclosures: []string{arrD.Encoded}}).Serialize()
		_, err = sdjwt.Verify(compact, sdjwt.VerifyOptions{
			IssuerVerify: issuerVerifyOpts(&issuerKey.PublicKey),
		})
		if !errors.Is(err, sdjwt.ErrInvalidDisclosure) {
			t.Fatalf("expected ErrInvalidDisclosure, got %v", err)
		}
	})

	t.Run("malformed compact string rejected", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{"", "no-tilde", "~", "a~~"} {
			if _, err := sdjwt.Parse(bad); !errors.Is(err, sdjwt.ErrMalformed) {
				t.Errorf("Parse(%q): expected ErrMalformed, got %v", bad, err)
			}
		}
	})

	t.Run("malformed disclosure rejected", func(t *testing.T) {
		t.Parallel()
		badJSON := base64.RawURLEncoding.EncodeToString([]byte(`["only-one"]`))
		if _, err := sdjwt.ParseDisclosure(badJSON, sdjwt.HashAlgSHA256); !errors.Is(err, sdjwt.ErrInvalidDisclosure) {
			t.Fatalf("expected ErrInvalidDisclosure, got %v", err)
		}
	})
}

func ExampleIssue() {
	issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	issued, _ := sdjwt.Issue(sdjwt.IssueOptions{
		Algorithm:         jwa.ES256,
		SigningKey:        issuerKey,
		PlainClaims:       map[string]any{"iss": "https://issuer.example.com"},
		DisclosableClaims: map[string]any{"given_name": "Alice", "email": "alice@example.com"},
	})

	// Holder discloses only given_name.
	pres, _ := sdjwt.PresentByClaimNames(issued, []string{"given_name"}, nil)

	verified, _ := sdjwt.Verify(pres.Serialize(), sdjwt.VerifyOptions{
		IssuerVerify: jws.VerifyOptions{
			KeyFunc:    jws.StaticKey(&issuerKey.PublicKey),
			Algorithms: jwa.DefaultRegistry(),
			Allowed:    []string{jwa.ES256.Name()},
		},
	})
	fmt.Println(verified.Claims["given_name"], verified.Claims["email"] == nil)
	// Output: Alice true
}
