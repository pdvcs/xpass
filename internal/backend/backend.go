package backend

type Backend interface {
	Encrypt(plaintext []byte, recipients []string) ([]byte, error)
	Decrypt(ciphertext []byte) ([]byte, error)
}
