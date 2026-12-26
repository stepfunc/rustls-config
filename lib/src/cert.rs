//! Reads the fields of a certificate that this crate checks itself, and decodes nothing else
//!
//! rustls has verified or pinned the certificate by the time these fields are read, so a field
//! that neither check depends on is skipped whatever it holds.

use std::ops::RangeInclusive;

use der::asn1::{AnyRef, ContextSpecific, GeneralizedTime, UtcTime};
use der::{Decode, Reader, SliceReader, Tag, TagNumber, Tagged};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DistinguishedName, Error};

/// The content of the OID 2.5.4.3
const COMMON_NAME: [u8; 3] = [0x55, 0x04, 0x03];
/// The content of the OID 2.5.29.17
const SUBJECT_ALT_NAME: [u8; 3] = [0x55, 0x1d, 0x11];

/// The times that the certificate `cert` is valid from and to
pub(crate) fn validity(cert: &[u8]) -> der::Result<RangeInclusive<UnixTime>> {
    fields(cert)?
        .validity
        .sequence(|validity| Ok(time(validity)?..=time(validity)?))
}

/// The name of the authority that issued the certificate `cert`
pub(crate) fn issuer(cert: &[u8]) -> der::Result<DistinguishedName> {
    Ok(DistinguishedName::in_sequence(fields(cert)?.issuer.value()))
}

/// Whether the common name of `cert` stands in for a subject alternative name and is `name`
///
/// It does when `name` is a DNS name, the certificate has no subject alternative name extension,
/// and its subject has one common name, which is `name` exactly.
pub(crate) fn common_name_matches(
    cert: &CertificateDer<'_>,
    name: &ServerName<'_>,
) -> Result<bool, Error> {
    let ServerName::DnsName(name) = name else {
        return Ok(false);
    };
    common_name_is(cert, name.as_ref())
        .map_err(|err| Error::General(format!("unable to read the peer certificate: {err}")))
}

fn common_name_is(cert: &[u8], name: &str) -> der::Result<bool> {
    let fields = fields(cert)?;
    if let Some(extensions) = fields.extensions {
        if has_subject_alt_name(extensions)? {
            return Ok(false);
        }
    }
    let names = common_names(fields.subject)?;
    let [common_name] = names.as_slice() else {
        return Ok(false);
    };
    // a DNS name is ASCII, which these four types encode as the same octets
    let text = matches!(
        common_name.tag(),
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String | Tag::TeletexString
    );
    Ok(text && common_name.value() == name.as_bytes())
}

/// The fields of a certificate that this crate reads, not yet decoded
struct Fields<'a> {
    issuer: AnyRef<'a>,
    validity: AnyRef<'a>,
    subject: AnyRef<'a>,
    /// The list inside the `[3]` field, if the certificate has one
    extensions: Option<AnyRef<'a>>,
}

fn fields(cert: &[u8]) -> der::Result<Fields<'_>> {
    AnyRef::from_der(cert)?.sequence(|cert| {
        let fields = cert.sequence(tbs_fields)?;
        cert.tlv_bytes()?; // signatureAlgorithm
        cert.tlv_bytes()?; // signatureValue
        Ok(fields)
    })
}

fn tbs_fields<'a>(tbs: &mut SliceReader<'a>) -> der::Result<Fields<'a>> {
    ContextSpecific::<AnyRef<'_>>::decode_explicit(tbs, TagNumber(0))?; // version
    tbs.tlv_bytes()?; // serialNumber
    tbs.tlv_bytes()?; // signature
    let issuer = AnyRef::decode(tbs)?;
    let validity = AnyRef::decode(tbs)?;
    let subject = AnyRef::decode(tbs)?;
    tbs.tlv_bytes()?; // subjectPublicKeyInfo

    // rustls refuses a certificate with anything else after the key
    let extensions = ContextSpecific::decode_explicit(tbs, TagNumber(3))?.map(|field| field.value);
    Ok(Fields {
        issuer,
        validity,
        subject,
        extensions,
    })
}

/// The next of a validity's two times, each a UTCTime or a GeneralizedTime
fn time(validity: &mut SliceReader<'_>) -> der::Result<UnixTime> {
    let time = AnyRef::decode(validity)?;
    let since_epoch = match time.tag() {
        Tag::UtcTime => time.decode_as::<UtcTime>()?.to_unix_duration(),
        _ => time.decode_as::<GeneralizedTime>()?.to_unix_duration(),
    };
    Ok(UnixTime::since_unix_epoch(since_epoch))
}

fn has_subject_alt_name(extensions: AnyRef<'_>) -> der::Result<bool> {
    extensions.sequence(|extensions| {
        let mut found = false;
        while !extensions.is_finished() {
            found |= is_oid(entry(extensions)?.0, &SUBJECT_ALT_NAME);
        }
        Ok(found)
    })
}

/// The value of every common name attribute in the name `subject`
fn common_names(subject: AnyRef<'_>) -> der::Result<Vec<AnyRef<'_>>> {
    let mut names = Vec::new();
    subject.sequence(|subject| {
        while !subject.is_finished() {
            // one relative distinguished name, a set of attributes
            let name = AnyRef::decode(subject)?;
            name.tag().assert_eq(Tag::Set)?;
            let mut attributes = SliceReader::new(name.value())?;
            while !attributes.is_finished() {
                let (id, value) = entry(&mut attributes)?;
                if is_oid(id, &COMMON_NAME) {
                    names.push(AnyRef::from_der(value)?);
                }
            }
        }
        Ok::<_, der::Error>(())
    })?;
    Ok(names)
}

/// The id that the next extension or attribute in `reader` starts with, and what follows the id
///
/// What follows isn't decoded here, since decoding refuses tags it doesn't know.
fn entry<'a>(reader: &mut SliceReader<'a>) -> der::Result<(AnyRef<'a>, &'a [u8])> {
    reader.sequence(|entry| {
        let id = AnyRef::decode(entry)?;
        Ok((id, entry.read_slice(entry.remaining_len())?))
    })
}

/// OIDs are compared in their encoded form, since decoding refuses long ones
fn is_oid(id: AnyRef<'_>, content: &[u8]) -> bool {
    id.tag() == Tag::ObjectIdentifier && id.value() == content
}

#[cfg(test)]
mod tests {
    use super::*;

    const UTF8: u8 = 0x0c;
    const PRINTABLE: u8 = 0x13;
    const TELETEX: u8 = 0x14;
    const IA5: u8 = 0x16;
    const VISIBLE: u8 = 0x1a;
    const UNIVERSAL: u8 = 0x1c;

    const ORGANIZATIONAL_UNIT: [u8; 3] = [0x55, 0x04, 0x0b];

    /// The name that the tests look for, which a PrintableString can't hold
    const NAME: &str = "my_server";

    /// A DER value with the tag `tag`
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match u8::try_from(content.len()) {
            Ok(len) if len < 0x80 => out.push(len),
            Ok(len) => out.extend([0x81, len]),
            Err(_) => {
                out.push(0x82);
                out.extend(u16::try_from(content.len()).unwrap().to_be_bytes());
            }
        }
        out.extend(content);
        out
    }

    fn sequence(parts: &[&[u8]]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }

    /// A name attribute of the type `oid`, whose value is `text` in the string type `tag`
    fn attribute(oid: &[u8], tag: u8, text: &str) -> Vec<u8> {
        sequence(&[&tlv(0x06, oid), &tlv(tag, text.as_bytes())])
    }

    fn common_name(tag: u8, text: &str) -> Vec<u8> {
        attribute(&COMMON_NAME, tag, text)
    }

    /// A name with each of `attributes` in a relative distinguished name of its own
    fn name(attributes: &[Vec<u8>]) -> Vec<u8> {
        let names: Vec<Vec<u8>> = attributes.iter().map(|x| tlv(0x31, x)).collect();
        tlv(0x30, &names.concat())
    }

    /// An extension with the id `oid` and an empty sequence as its value
    fn extension(oid: &[u8]) -> Vec<u8> {
        sequence(&[&tlv(0x06, oid), &tlv(0x04, &[0x30, 0x00])])
    }

    /// The parts of a certificate that the tests vary, each already encoded
    struct Certificate {
        serial: Vec<u8>,
        validity: Vec<u8>,
        subject: Vec<u8>,
        /// `None` leaves the extensions field out
        extensions: Option<Vec<Vec<u8>>>,
    }

    impl Certificate {
        fn with_subject(subject: Vec<u8>) -> Self {
            let time = tlv(0x17, b"250101000000Z");
            Self {
                serial: tlv(0x02, &[0x01]),
                validity: sequence(&[&time, &time]),
                subject,
                extensions: None,
            }
        }

        /// A certificate whose one common name is [`NAME`], with the extensions `extensions`
        fn with_extensions(extensions: &[Vec<u8>]) -> Self {
            Self {
                extensions: Some(extensions.to_vec()),
                ..Self::with_subject(name(&[common_name(UTF8, NAME)]))
            }
        }

        /// The certificate in DER, with an Ed25519 key and a signature of the right length that
        /// nothing checks
        fn der(&self) -> Vec<u8> {
            let version = tlv(0xa0, &tlv(0x02, &[0x02]));
            let ed25519 = sequence(&[&tlv(0x06, &[0x2b, 0x65, 0x70])]);
            let key = sequence(&[&ed25519, &tlv(0x03, &[0; 33])]);
            let extensions = self.extensions.as_ref().map_or(Vec::new(), |extensions| {
                tlv(0xa3, &tlv(0x30, &extensions.concat()))
            });
            let tbs = sequence(&[
                &version,
                &self.serial,
                &ed25519,
                &name(&[common_name(UTF8, "authority")]),
                &self.validity,
                &self.subject,
                &key,
                &extensions,
            ]);
            sequence(&[&tbs, &ed25519, &tlv(0x03, &[0; 65])])
        }

        /// Whether the common name stands in for a subject alternative name and is [`NAME`]
        fn matches(&self) -> bool {
            common_name_is(&self.der(), NAME).unwrap()
        }
    }

    fn subject_matches(attributes: &[Vec<u8>]) -> bool {
        Certificate::with_subject(name(attributes)).matches()
    }

    #[test]
    fn the_common_name_matches_in_each_text_type() {
        assert!(subject_matches(&[common_name(UTF8, NAME)]));
        assert!(subject_matches(&[common_name(PRINTABLE, NAME)]));
        assert!(subject_matches(&[common_name(IA5, NAME)]));
        assert!(subject_matches(&[common_name(TELETEX, NAME)]));
    }

    #[test]
    fn the_common_name_matches_whatever_the_other_attributes_hold() {
        // an id too long to decode, and a string type that the decoder doesn't know
        let private = attribute(&[0x2b; 40], UNIVERSAL, "\0\0\0x");
        assert!(subject_matches(&[
            attribute(&ORGANIZATIONAL_UNIT, TELETEX, "first"),
            attribute(&ORGANIZATIONAL_UNIT, UTF8, "second"),
            private,
            common_name(UTF8, NAME),
        ]));
    }

    #[test]
    fn the_common_name_matches_beside_another_attribute_in_its_set() {
        let set = [
            attribute(&ORGANIZATIONAL_UNIT, UTF8, "unit"),
            common_name(UTF8, NAME),
        ]
        .concat();
        let subject = tlv(0x30, &tlv(0x31, &set));
        assert!(Certificate::with_subject(subject).matches());
    }

    #[test]
    fn the_common_name_matches_whatever_the_skipped_fields_hold() {
        let certificate = Certificate {
            // no content, which isn't an integer
            serial: tlv(0x02, &[]),
            // an id too long to decode
            extensions: Some(vec![extension(&[0x2b; 40])]),
            ..Certificate::with_subject(name(&[common_name(UTF8, NAME)]))
        };
        assert!(certificate.matches());
    }

    #[test]
    fn the_common_name_is_compared_as_the_name_was_given() {
        let mixed = "My_Server";
        let certificate = Certificate::with_subject(name(&[common_name(UTF8, mixed)])).der();
        let certificate = CertificateDer::from(certificate);
        assert_eq!(
            common_name_matches(&certificate, &ServerName::try_from(mixed).unwrap()),
            Ok(true)
        );
    }

    #[test]
    fn a_relative_distinguished_name_that_isnt_a_set_is_refused() {
        let subject = tlv(0x30, &sequence(&[&common_name(UTF8, NAME)]));
        common_name_is(&Certificate::with_subject(subject).der(), NAME).unwrap_err();
    }

    #[test]
    fn a_common_name_that_differs_does_not_match() {
        assert!(!subject_matches(&[common_name(UTF8, "My_Server")]));
        assert!(!subject_matches(&[common_name(UTF8, "my_serve")]));
        assert!(!subject_matches(&[common_name(UTF8, "my_server\0")]));
    }

    #[test]
    fn only_one_common_name_in_a_text_type_matches() {
        assert!(!subject_matches(&[
            common_name(UTF8, NAME),
            common_name(UTF8, NAME)
        ]));
        assert!(!subject_matches(&[common_name(VISIBLE, NAME)]));
        assert!(!subject_matches(&[
            common_name(UTF8, NAME),
            common_name(VISIBLE, NAME)
        ]));
    }

    #[test]
    fn another_attribute_is_not_the_common_name() {
        let unit = attribute(&ORGANIZATIONAL_UNIT, UTF8, NAME);
        assert!(!subject_matches(std::slice::from_ref(&unit)));
        assert!(!subject_matches(&[unit, common_name(UTF8, "other")]));
        // ids that the common name's begins, and that begin with it
        assert!(!subject_matches(&[attribute(&[0x55, 0x04], UTF8, NAME)]));
        assert!(!subject_matches(&[attribute(
            &[0x55, 0x04, 0x03, 0x01],
            UTF8,
            NAME
        )]));
    }

    #[test]
    fn a_subject_alt_name_turns_the_common_name_off() {
        let other = extension(&[0x55, 0x1d, 0x13]);
        let subject_alt_name = extension(&SUBJECT_ALT_NAME);
        assert!(
            !Certificate::with_extensions(&[subject_alt_name.clone(), other.clone()]).matches()
        );
        assert!(!Certificate::with_extensions(&[other, subject_alt_name]).matches());
    }

    #[test]
    fn other_extensions_leave_the_common_name_on() {
        assert!(Certificate::with_extensions(&[]).matches());
        // the issuer's alternative name
        assert!(Certificate::with_extensions(&[extension(&[0x55, 0x1d, 0x12])]).matches());
        // ids that the subject alternative name's begins, and that begin with it
        assert!(Certificate::with_extensions(&[extension(&[0x55, 0x1d])]).matches());
        assert!(Certificate::with_extensions(&[extension(&[0x55, 0x1d, 0x11, 0x01])]).matches());
    }

    #[test]
    fn only_a_dns_name_matches_the_common_name() {
        let address = "10.0.0.1";
        let certificate = Certificate::with_subject(name(&[common_name(UTF8, address)])).der();
        let certificate = CertificateDer::from(certificate);
        assert_eq!(
            common_name_matches(&certificate, &ServerName::try_from(address).unwrap()),
            Ok(false)
        );
    }

    #[test]
    fn the_validity_is_read_from_either_time_type() {
        let certificate = Certificate {
            validity: sequence(&[&tlv(0x17, b"491231235959Z"), &tlv(0x18, b"20500101000000Z")]),
            ..Certificate::with_subject(name(&[]))
        };
        let seconds = |x| UnixTime::since_unix_epoch(std::time::Duration::from_secs(x));
        assert_eq!(
            validity(&certificate.der()),
            Ok(seconds(2_524_607_999)..=seconds(2_524_608_000))
        );
    }
}
