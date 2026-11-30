package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
)

var b64 = base64.RawURLEncoding

// JWK is the subset of RFC 7517 fields we produce and consume.
type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid,omitempty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

// SigningKey is the service's own RSA key.
type SigningKey struct {
	Private *rsa.PrivateKey
	Kid     string
	JWK     JWK
}

// LoadOrCreateSigningKey reads a PEM RSA key from path, generating and
// persisting a new 2048-bit key if the file does not exist.
func LoadOrCreateSigningKey(path string) (*SigningKey, bool, error) {
	created := false
	data, err := os.ReadFile(path)
	var priv *rsa.PrivateKey
	switch {
	case errors.Is(err, os.ErrNotExist):
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, false, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, false, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, false, err
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return nil, false, err
		}
		created = true
	case err != nil:
		return nil, false, err
	default:
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, false, fmt.Errorf("%s: no PEM block", path)
		}
		if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			var ok bool
			if priv, ok = k.(*rsa.PrivateKey); !ok {
				return nil, false, fmt.Errorf("%s: not an RSA key", path)
			}
		} else if priv, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
			return nil, false, fmt.Errorf("%s: %w", path, err)
		}
	}

	jwk := JWK{
		Kty: "RSA",
		Use: "sig",
		Alg: "RS256",
		N:   b64.EncodeToString(priv.N.Bytes()),
		E:   b64.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
	}
	jwk.Kid = rsaThumbprint(jwk)
	return &SigningKey{Private: priv, Kid: jwk.Kid, JWK: jwk}, created, nil
}

// rsaThumbprint computes the RFC 7638 JWK thumbprint.
func rsaThumbprint(k JWK) string {
	canon := fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`, k.E, k.N)
	sum := sha256.Sum256([]byte(canon))
	return b64.EncodeToString(sum[:])
}

// PublicKey converts a JWK into a Go public key. Only signing keys are
// returned; encryption keys yield an error.
func (k JWK) PublicKey() (crypto.PublicKey, error) {
	if k.Use != "" && k.Use != "sig" {
		return nil, fmt.Errorf("kid %s: use=%s is not a signing key", k.Kid, k.Use)
	}
	switch k.Kty {
	case "RSA":
		n, err := b64.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		e, err := b64.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("kid %s: unsupported curve %s", k.Kid, k.Crv)
		}
		x, err := b64.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		y, err := b64.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
	}
	return nil, fmt.Errorf("kid %s: unsupported kty %s", k.Kid, k.Kty)
}

// keyIDOf returns the "kid" of a raw JWK JSON object.
func keyIDOf(raw json.RawMessage) string {
	var k struct {
		Kid string `json:"kid"`
	}
	_ = json.Unmarshal(raw, &k)
	return k.Kid
}
