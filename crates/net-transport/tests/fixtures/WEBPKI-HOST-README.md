# Host-only Web PKI test fixtures

Test-only certificates for `crates/net-transport/tests/webpki_host.rs`.
They are NOT trust anchors for, and are never compiled into, any guest image.

Generated with Python `cryptography` (P-256, SHA-256 signatures):

- `webpki-host-root.der`: CN=CyxiaOS WebPKI Host Test Root, CA (keyCertSign/cRLSign),
  valid 2024-01-01 .. 2035-01-01, serial 0x4359584941.
- `webpki-host-leaf.der`: CN=www.example.test, SAN DNS www.example.test + example.test,
  serverAuth, valid 2024-01-01 .. 2031-01-01, issued by the root above.
- `webpki-host-leaf-key.der`: PKCS#8 private key for the leaf (test only).
- `webpki-host-other-root.der`: a second test CA not trusted by the positive tests.
