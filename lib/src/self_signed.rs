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
    /// subjects
    subjects: Vec<DistinguishedName>,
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

        let mut root_cert_store = RootCertStore::empty();

        root_cert_store.add(expected.clone())?;

        Ok(Self {
            expected_peer_cert: expected,
            validity,
            subjects: root_cert_store.subjects(),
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
        self.subjects.as_slice()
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

    /// Verify the expected certificate itself at `seconds` after the Unix epoch
    fn verify_at(seconds: u64) -> Result<(), Error> {
        let certificate = CertificateDer::from(::pem::parse(CERTIFICATE).unwrap().into_contents());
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
}
