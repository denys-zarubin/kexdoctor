package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
)

func keys() {
	// key, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	signer, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	legacy, _ := rsa.GenerateKey(rand.Reader, 2048)
	test, _ := rsa.GenerateKey(rand.Reader, 1024) // kexdoctor:ignore test vector
	// kexdoctor:ignore
	other, _ := rsa.GenerateKey(rand.Reader, 3072)
	_, _, _, _ = signer, legacy, test, other
}

var cfg = &tls.Config{
	CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
}
