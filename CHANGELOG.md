# 0.4.3
* :sparkles: Traditional encrypted PKCS #1 private keys (`RSA PRIVATE KEY` with `DEK-Info` and `Proc-Type` headers) can be decrypted with a password alongside PKCS #8. AES-128-CBC, AES-192-CBC, AES-256-CBC and DES-EDE3-CBC are supported.
* :bell: Configurations use the crypto provider that the crate's feature selects (`crypto-ring` or `crypto-aws-lc`) for everything. Before, the cipher suites and key exchange groups came from the process-default provider if the application had installed one.
* :bug: The common name fallback (`SanOrCommonName`) reads only the subject's common name and whether the certificate has a subject alternative name extension. It no longer fails for a certificate whose subject repeats an attribute such as `OU`, or over other fields that the fallback doesn't use. A common name in a TeletexString now matches, and a certificate with no common name, or more than one, fails as not valid for the name where it was a general error.
* :bug: A configuration whose `ProtocolVersions` allows no version is an error. It panicked before.
* :bug: A server in `self_signed` mode names the issuer of the client certificate that it expects as the acceptable certificate authority. It named the certificate's subject, so a client that chooses its certificate by issuer, as Java does, found none if an authority had issued it. Nothing changes for a self-signed certificate.
* :wrench: Build with rustls 0.23.49, which deprecates the builders that use the process-default provider. The minimum is now rustls 0.23.24, the oldest version the crate has built with since 0.4.0.
* :wrench: `rx509` is no longer a dependency, so `Error` no longer implements `From<rx509::der::ASNError>`.

# 0.4.2
* :shield: Update `pkcs8` to 0.11, so `block-buffer` 0.10, which scanners flag for [GHSA-qwgh-2vcv-g2f7](https://github.com/advisories/GHSA-qwgh-2vcv-g2f7), is replaced by 0.12.1. Earlier versions aren't affected: the advisory's inline cursor doesn't exist in 0.10, and the crate uses it only to decrypt a password-protected private key file.
* :wrench: Rust 1.85 is still the minimum, but the newest versions of some dependencies need a later compiler. Cargo's MSRV-aware resolver (`resolver.incompatible-rust-versions = "fallback"`) picks versions that support 1.85.

# 0.4.1
* :bug: Remove a debug `println!` that wrote the client certificate verification result to stdout on every handshake of a server using authority-based client verification.
* :wrench: Set `rust-version` to 1.85, the minimum the current dependencies require.
* :wrench: Build the docs.rs documentation with the `crypto-ring` provider, since the crate requires one.
* :wrench: Run CI on every change, and publish releases from CI with crates.io trusted publishing.

# 0.4.0
* :wrench: Make `ring` or `aws-lc-rs` configurable via features

# 0.3.2
* :wrench: Switch back to `ring` because of build complications on embedded platforms.

# 0.3.1
* :wrench: Remove dependency on `ring`.

# 0.3.0
* :wrench: Upgrade to rustls 0.23 which uses `aws-lc` instead of `ring`.

# 0.2.0
* :wrench: Upgrade to rustls 0.22 and refactor how the custom name verifiers work. See [#3](https://github.com/stepfunc/rustls-config/pull/3).
* :mag: Add integration tests with test certificates

# 0.1.2
Update to rustls-webpki 0.101.3