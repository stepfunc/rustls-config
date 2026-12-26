use std::ops::RangeInclusive;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::ClientCertVerified;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, RootCertStore,
    SignatureScheme,
};

/// Verifier that can used as a client or server verifier based on a pre-shared peer certificate
#[derive(Debug)]
pub(crate) struct SelfSignedVerifier {
    /// expected certificate
    expected_peer_cert: CertificateDer<'static>,
    /// when the expected certificate is valid, read once
    validity: RangeInclusive<UnixTime>,
    /// the expected certificate's issuer, by which a client may choose its certificate
    issuers: [DistinguishedName; 1],
    /// the signature algorithms of the crate's crypto provider
    algorithms: WebPkiSupportedAlgorithms,
}

impl SelfSignedVerifier {
    /// Create a verifier specifying the expected peer certificate.
    ///
    /// This reads the certificate's validity (not before, not after), which each handshake checks
    /// the time against. An error is returned if it can't be read.
    pub(crate) fn create(expected: CertificateDer<'static>) -> Result<Self, crate::Error> {
        let validity = crate::cert::validity(&expected).map_err(crate::Error::certificate)?;
        let issuer = crate::cert::issuer(&expected).map_err(crate::Error::certificate)?;

        // refuses a certificate that rustls can't read
        RootCertStore::empty().add(expected.clone())?;

        Ok(Self {
            expected_peer_cert: expected,
            validity,
            issuers: [issuer],
            algorithms: crate::crypto_provider().signature_verification_algorithms,
        })
    }

    fn verify_peer(
        &self,
        end_entity: &CertificateDer,
        intermediates: &[CertificateDer],
        now: UnixTime,
    ) -> Result<(), Error> {
        // Check that no intermediate certificates are present
        if !intermediates.is_empty() {
            let msg = format!(
                "client sent {} intermediate certificates, expected none",
                intermediates.len()
            );
            return Err(Error::General(msg));
        }

        // Check that presented certificate matches byte-for-byte the expected certificate
        if end_entity != &self.expected_peer_cert {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }

        if !self.validity.contains(&now) {
            return Err(Error::InvalidCertificate(CertificateError::Expired));
        }

        // We do not validate DNS name. Checking the full certificate for equality is more powerful

        Ok(())
    }
}

impl rustls::server::danger::ClientCertVerifier for SelfSignedVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.issuers
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer,
        intermediates: &[CertificateDer],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.verify_peer(end_entity, intermediates, now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

impl rustls::client::danger::ServerCertVerifier for SelfSignedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer,
        intermediates: &[CertificateDer],
        _server_name: &ServerName,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.verify_peer(end_entity, intermediates, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// Valid from 2023-12-18 22:29:16, a UTCTime, to 2053-12-10 22:29:16, a GeneralizedTime
    const CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----
MIIBPzCB8qADAgECAhBAetxBvojwNUZ5lI8OYql/MAUGAytlcDAPMQ0wCwYDVQQD
EwRiaWxsMCAXDTIzMTIxODIyMjkxNloYDzIwNTMxMjEwMjIyOTE2WjAPMQ0wCwYD
VQQDEwRiaWxsMCowBQYDK2VwAyEA02wy7lYEN2cRhAd3iugdLmP3RgBxj8vNngg6
1SBwKbOjYjBgMA4GA1UdDwEB/wQEAwIHgDAdBgNVHSUEFjAUBggrBgEFBQcDAQYI
KwYBBQUHAwIwHQYDVR0OBBYEFPL6Dm393HVDf8A2hRuHMtRkbRnTMBAGA1UdEQQJ
MAeCBW90aGVyMAUGAytlcANBAMiPo+FfVcm1hG1b629bmWyARVHtvA3sh5DMmZxa
9IG2M+3NRK09oQQU5afJlRp1NLemucSoHqvGa2r6hEgA2gQ=
-----END CERTIFICATE-----";

    /// Issued to `myclient` by `TestRootCA`
    const ISSUED: &str = "-----BEGIN CERTIFICATE-----
MIIBcDCCASKgAwIBAgIQOL27ah/Ig5L7sxRHSTgWfDAFBgMrZXAwFTETMBEGA1UE
AxMKVGVzdFJvb3RDQTAgFw0yMzEyMTgyMzM0MDNaGA8yMDUzMTIxMDIzMzQwM1ow
EzERMA8GA1UEAxMIbXljbGllbnQwKjAFBgMrZXADIQD85X6VwMka3iijm6aS0ESS
SsLaxrB3nv4Y3c5IGrElpaOBhzCBhDAOBgNVHQ8BAf8EBAMCB4AwHQYDVR0lBBYw
FAYIKwYBBQUHAwEGCCsGAQUFBwMCMB0GA1UdDgQWBBSuhGDrhDZ3RNa5AnEryjhk
rnMmPTAfBgNVHSMEGDAWgBR9q6KvuF+uCGKRjlg5fRbLSrz8hTATBgNVHREEDDAK
gghjbGllbnQyMTAFBgMrZXADQQDK9VibNP3AJOuTBN4lGtP4qlQtxaJ3P/CDskhl
1bYo+A55YKESS+HFPf118RVQqjM2I63GxDPEvghwMy7s2ZUC
-----END CERTIFICATE-----";

    fn certificate(pem: &str) -> CertificateDer<'static> {
        CertificateDer::from(::pem::parse(pem).unwrap().into_contents())
    }

    /// The names of certificate authorities that a server which expects `pem` sends to a client
    fn authorities(pem: &str) -> Vec<Vec<u8>> {
        let verifier = SelfSignedVerifier::create(certificate(pem)).unwrap();
        rustls::server::danger::ClientCertVerifier::root_hint_subjects(&verifier)
            .iter()
            .map(|name| name.as_ref().to_vec())
            .collect()
    }

    #[test]
    fn a_server_names_the_issuer_of_the_certificate_that_it_expects() {
        // each is a name with one attribute, the common name
        let bill = b"\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x13\x04bill";
        let authority = b"\x30\x15\x31\x13\x30\x11\x06\x03\x55\x04\x03\x13\x0aTestRootCA";
        assert_eq!(authorities(CERTIFICATE), [bill]);
        assert_eq!(authorities(ISSUED), [authority]);
    }

    /// Verify the expected certificate itself at `seconds` after the Unix epoch
    fn verify_at(seconds: u64) -> Result<(), Error> {
        let certificate = certificate(CERTIFICATE);
        let verifier = SelfSignedVerifier::create(certificate.clone()).unwrap();
        let now = UnixTime::since_unix_epoch(Duration::from_secs(seconds));
        verifier.verify_peer(&certificate, &[], now)
    }

    #[test]
    fn the_expected_certificate_is_accepted_from_its_first_valid_second_to_its_last() {
        let expired = Err(Error::InvalidCertificate(CertificateError::Expired));
        assert_eq!(verify_at(1_702_938_555), expired);
        assert_eq!(verify_at(1_702_938_556), Ok(()));
        assert_eq!(verify_at(2_649_018_556), Ok(()));
        assert_eq!(verify_at(2_649_018_557), expired);
    }

    // the issuer that a server names isn't enough: another certificate from it is refused
    #[test]
    fn a_server_accepts_only_the_certificate_that_it_expects() {
        let expected = certificate(ISSUED);
        let mut other = expected.to_vec();
        *other.last_mut().unwrap() ^= 1;
        let verifier = SelfSignedVerifier::create(expected.clone()).unwrap();
        let verify = |certificate: &CertificateDer<'_>| {
            rustls::server::danger::ClientCertVerifier::verify_client_cert(
                &verifier,
                certificate,
                &[],
                *verifier.validity.start(),
            )
            .map(|_| ())
        };
        assert_eq!(verify(&expected), Ok(()));
        assert_eq!(
            verify(&other.into()),
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        );
    }

    #[test]
    fn a_certificate_that_rustls_cannot_read_is_refused() {
        // an X.509 version 2 certificate, whose issuer and validity can be read
        let mut der = certificate(ISSUED).to_vec();
        let version = [0xa0, 3, 2, 1, 2];
        let start = der.windows(5).position(|x| x == version).unwrap();
        *der.get_mut(start..).unwrap().get_mut(4).unwrap() = 1;
        SelfSignedVerifier::create(der.into()).unwrap_err();
    }
}
