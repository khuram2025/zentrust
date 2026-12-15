Test-only key material. `test-rsa.der` is a throwaway RSA-2048 private key
(PKCS#1) used to sign RS256 ID tokens in the OIDC unit tests, and
`test-rsa.n` is its modulus in base64url. Never use it for anything else.
