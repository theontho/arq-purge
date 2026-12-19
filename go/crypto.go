package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"errors"
)

type keyset struct{ encryption, mac, salt []byte }

func authenticate(key, tag, payload []byte) bool {
	h := hmac.New(sha256.New, key)
	h.Write(payload)
	return hmac.Equal(tag, h.Sum(nil))
}

// Both envelopes authenticate the IV and ciphertext before decrypting in place.
func decryptCBC(key, iv, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != aes.BlockSize || len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, errors.New("invalid CBC framing")
	}
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(ciphertext, ciphertext)
	pad := int(ciphertext[len(ciphertext)-1])
	if pad == 0 || pad > aes.BlockSize || !bytes.Equal(ciphertext[len(ciphertext)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, errors.New("invalid CBC padding")
	}
	return ciphertext[:len(ciphertext)-pad], nil
}

func decryptKeyset(data []byte, password string) (*keyset, error) {
	b, ok := bytes.CutPrefix(data, []byte("ARQ_ENCRYPTED_MASTER_KEYS"))
	if !ok || len(b) < 72 || (len(b)-56)%16 != 0 {
		return nil, errors.New("invalid keyset framing")
	}
	derived, err := pbkdf2.Key(sha256.New, password, b[:8], 200000, 64)
	if err != nil {
		return nil, err
	}
	if !authenticate(derived[32:], b[8:40], b[40:]) {
		return nil, errors.New("incorrect password or damaged keyset")
	}
	plain, err := decryptCBC(derived[:32], b[40:56], b[56:])
	if err != nil {
		return nil, err
	}
	r := reader{raw: plain}
	r.u32() // version
	keys := &keyset{encryption: r.data(), mac: r.data()}
	if len(r.raw) > 0 {
		keys.salt = r.data()
	}
	if r.finish() != nil || len(keys.encryption) != 32 || len(keys.mac) != 32 {
		return nil, errors.New("malformed keyset")
	}
	return keys, nil
}

func (k *keyset) decrypt(data []byte) ([]byte, error) {
	if k == nil {
		return data, nil
	}
	const header = 116
	if len(data) < header+16 || (len(data)-header)%16 != 0 || !bytes.HasPrefix(data, []byte("ARQO")) {
		return nil, errors.New("invalid ARQO framing")
	}
	if !authenticate(k.mac, data[4:36], data[36:]) {
		return nil, errors.New("ARQO HMAC mismatch")
	}
	metadata, err := decryptCBC(k.encryption, data[36:52], data[52:header])
	if err != nil || len(metadata) != 48 {
		return nil, errors.New("invalid ARQO metadata")
	}
	return decryptCBC(metadata[16:], metadata[:16], data[header:])
}
