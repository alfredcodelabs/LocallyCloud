//! Bounded DER and PEM validation for the supported RSA import profile.
//! Validated leaves and intermediates are retained only for the internal TLS capability.

use ring::signature::{KeyPair, RsaKeyPair, UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use rustls_pki_types::{CertificateDer, UnixTime};
use std::time::Duration;
use time::{Date, Month, PrimitiveDateTime, Time};
use zeroize::Zeroizing;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct MaterialMetadata {
    pub domain: String,
    pub names: Vec<String>,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: i64,
    pub not_after: i64,
    pub key_algorithm: String,
}

pub(super) struct ValidatedMaterial {
    pub metadata: MaterialMetadata,
    pub certificate_der: Vec<u8>,
    pub intermediates_der: Vec<Vec<u8>>,
    pub private_key_der: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Copy)]
struct Der<'a> {
    tag: u8,
    value: &'a [u8],
    full: &'a [u8],
}

fn take<'a>(input: &mut &'a [u8]) -> Result<Der<'a>, ()> {
    if input.len() < 2 {
        return Err(());
    }
    let start = *input;
    let tag = input[0];
    let mut offset = 2;
    let len = if input[1] & 0x80 == 0 {
        input[1] as usize
    } else {
        let count = (input[1] & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(());
        }
        offset += count;
        let mut len = 0usize;
        for byte in &input[2..offset] {
            len = (len << 8) | *byte as usize;
        }
        if len < 128 {
            return Err(());
        }
        len
    };
    let end = offset.checked_add(len).ok_or(())?;
    if end > input.len() {
        return Err(());
    }
    *input = &start[end..];
    Ok(Der {
        tag,
        value: &start[offset..end],
        full: &start[..end],
    })
}

fn expect<'a>(input: &mut &'a [u8], tag: u8) -> Result<Der<'a>, ()> {
    let item = take(input)?;
    if item.tag != tag {
        return Err(());
    }
    Ok(item)
}

fn sole(input: &[u8], tag: u8) -> Result<Der<'_>, ()> {
    let mut rest = input;
    let item = expect(&mut rest, tag)?;
    if !rest.is_empty() {
        return Err(());
    }
    Ok(item)
}

fn oid(sequence: &[u8], expected: &[u8]) -> Result<(), ()> {
    let mut rest = sequence;
    let actual = expect(&mut rest, 0x06)?;
    if actual.value != expected {
        return Err(());
    }
    Ok(())
}

fn name_cn(raw: &[u8]) -> Result<String, ()> {
    let name = sole(raw, 0x30)?;
    let mut rdns = name.value;
    while !rdns.is_empty() {
        let set = expect(&mut rdns, 0x31)?;
        let mut attrs = set.value;
        while !attrs.is_empty() {
            let attr = expect(&mut attrs, 0x30)?;
            let mut fields = attr.value;
            let kind = expect(&mut fields, 0x06)?;
            let value = take(&mut fields)?;
            if !fields.is_empty() {
                return Err(());
            }
            if kind.value == [0x55, 0x04, 0x03] {
                if ![0x0c, 0x13, 0x16].contains(&value.tag) {
                    return Err(());
                }
                let cn = std::str::from_utf8(value.value).map_err(|_| ())?;
                if cn.is_empty() || cn.len() > 253 {
                    return Err(());
                }
                return Ok(cn.to_owned());
            }
        }
    }
    Err(())
}

fn utc_timestamp(raw: Der<'_>) -> Result<i64, ()> {
    let text = std::str::from_utf8(raw.value).map_err(|_| ())?;
    let (year, tail) = match raw.tag {
        0x17 if text.len() == 13 && text.ends_with('Z') => {
            let year = text[0..2].parse::<i32>().map_err(|_| ())?;
            (
                if year >= 50 { 1900 + year } else { 2000 + year },
                &text[2..12],
            )
        }
        0x18 if text.len() == 15 && text.ends_with('Z') => {
            (text[0..4].parse::<i32>().map_err(|_| ())?, &text[4..14])
        }
        _ => return Err(()),
    };
    let month = tail[0..2].parse::<u8>().map_err(|_| ())?;
    let day = tail[2..4].parse::<u8>().map_err(|_| ())?;
    let hour = tail[4..6].parse::<u8>().map_err(|_| ())?;
    let minute = tail[6..8].parse::<u8>().map_err(|_| ())?;
    let second = tail[8..10].parse::<u8>().map_err(|_| ())?;
    let date = Date::from_calendar_date(year, Month::try_from(month).map_err(|_| ())?, day)
        .map_err(|_| ())?;
    let time = Time::from_hms(hour, minute, second).map_err(|_| ())?;
    Ok(PrimitiveDateTime::new(date, time)
        .assume_utc()
        .unix_timestamp())
}

#[derive(Default)]
struct Extensions {
    names: Vec<String>,
    is_ca: bool,
}

fn parse_extensions(raw: &[u8]) -> Result<Extensions, ()> {
    let extensions = sole(raw, 0x30)?;
    let mut entries = extensions.value;
    let mut parsed = Extensions::default();
    while !entries.is_empty() {
        let extension = expect(&mut entries, 0x30)?;
        let mut fields = extension.value;
        let kind = expect(&mut fields, 0x06)?;
        if fields.first() == Some(&0x01) {
            expect(&mut fields, 0x01)?;
        }
        let encoded = expect(&mut fields, 0x04)?;
        if !fields.is_empty() {
            return Err(());
        }
        if kind.value == [0x55, 0x1d, 0x11] {
            let general_names = sole(encoded.value, 0x30)?;
            let mut records = general_names.value;
            while !records.is_empty() {
                let item = take(&mut records)?;
                if item.tag == 0x82 {
                    let name = std::str::from_utf8(item.value).map_err(|_| ())?;
                    parsed.names.push(name.to_owned());
                }
            }
        } else if kind.value == [0x55, 0x1d, 0x13] {
            let mut constraints = sole(encoded.value, 0x30)?.value;
            if constraints.first() == Some(&0x01) {
                parsed.is_ca = expect(&mut constraints, 0x01)?.value == [0xff];
            }
        }
    }
    Ok(parsed)
}

fn valid_dns_name(raw: &str) -> bool {
    let name = raw.strip_prefix("*.").unwrap_or(raw);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

const MAX_CERTIFICATE_BYTES: usize = 32 * 1024;
const MAX_CHAIN_BYTES: usize = 256 * 1024;
const MAX_CHAIN_CERTIFICATES: usize = 8;

struct RsaCertificate<'a> {
    tbs: Der<'a>,
    signature: &'a [u8],
    issuer: Der<'a>,
    subject: Der<'a>,
    serial: Der<'a>,
    public_key: &'a [u8],
    not_before: i64,
    not_after: i64,
    extensions: Extensions,
}

impl<'a> RsaCertificate<'a> {
    fn parse(bytes: &'a [u8], now: i64) -> Result<Self, ()> {
        let mut envelope = sole(bytes, 0x30)?.value;
        let tbs = expect(&mut envelope, 0x30)?;
        let sig_alg = expect(&mut envelope, 0x30)?;
        let signature = expect(&mut envelope, 0x03)?;
        let signature = signature.value.strip_prefix(&[0]).ok_or(())?;
        if !envelope.is_empty() {
            return Err(());
        }
        const SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        oid(sig_alg.value, SHA256_RSA)?;
        let mut fields = tbs.value;
        let version = expect(&mut fields, 0xa0)?;
        if sole(version.value, 0x02)?.value != [2] {
            return Err(());
        }
        let serial = expect(&mut fields, 0x02)?;
        if serial.value.is_empty() || serial.value.len() > 20 {
            return Err(());
        }
        oid(expect(&mut fields, 0x30)?.value, SHA256_RSA)?;
        let issuer = expect(&mut fields, 0x30)?;
        let mut dates = expect(&mut fields, 0x30)?.value;
        let not_before = utc_timestamp(take(&mut dates)?)?;
        let not_after = utc_timestamp(take(&mut dates)?)?;
        if !dates.is_empty() || now < not_before || now >= not_after {
            return Err(());
        }
        let subject = expect(&mut fields, 0x30)?;
        let mut spki = expect(&mut fields, 0x30)?.value;
        const RSA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        oid(expect(&mut spki, 0x30)?.value, RSA_OID)?;
        let public_key = expect(&mut spki, 0x03)?
            .value
            .strip_prefix(&[0])
            .ok_or(())?;
        if !spki.is_empty() {
            return Err(());
        }
        let mut extensions = None;
        while !fields.is_empty() {
            let field = take(&mut fields)?;
            match field.tag {
                0xa3 if extensions.is_none() => extensions = Some(parse_extensions(field.value)?),
                0x81 | 0x82 => {}
                _ => return Err(()),
            }
        }
        Ok(Self {
            tbs,
            signature,
            issuer,
            subject,
            serial,
            public_key,
            not_before,
            not_after,
            extensions: extensions.unwrap_or_default(),
        })
    }

    fn verify_self_signed(&self) -> Result<(), ()> {
        if self.issuer.full != self.subject.full {
            return Err(());
        }
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, self.public_key)
            .verify(self.tbs.full, self.signature)
            .map_err(|_| ())
    }
}

pub(super) fn validate(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    certificate_chain_pem: Option<&[u8]>,
    now: i64,
) -> Result<ValidatedMaterial, ()> {
    if certificate_pem.is_empty()
        || certificate_pem.len() > MAX_CERTIFICATE_BYTES
        || private_key_pem.is_empty()
        || private_key_pem.len() > 5120
    {
        return Err(());
    }
    let [cert_pem]: [pem::Pem; 1] = pem::parse_many(certificate_pem)
        .map_err(|_| ())?
        .try_into()
        .map_err(|_| ())?;
    let [key_pem]: [pem::Pem; 1] = pem::parse_many(private_key_pem)
        .map_err(|_| ())?
        .try_into()
        .map_err(|_| ())?;
    if cert_pem.tag() != "CERTIFICATE" || key_pem.tag() != "PRIVATE KEY" {
        return Err(());
    }
    let private_key_der = Zeroizing::new(key_pem.into_contents());
    let certificate_der = cert_pem.into_contents();
    let leaf = RsaCertificate::parse(&certificate_der, now)?;
    let issuer_cn = name_cn(leaf.issuer.full)?;
    let subject_cn = name_cn(leaf.subject.full)?;
    let mut rsa = sole(leaf.public_key, 0x30)?.value;
    let modulus = expect(&mut rsa, 0x02)?.value;
    expect(&mut rsa, 0x02)?;
    if !rsa.is_empty() {
        return Err(());
    }
    let bits = modulus.strip_prefix(&[0]).unwrap_or(modulus).len() * 8;
    let key_algorithm = match bits {
        2048 => "RSA_2048",
        3072 => "RSA_3072",
        4096 => "RSA_4096",
        _ => return Err(()),
    };
    let key = RsaKeyPair::from_pkcs8(&private_key_der).map_err(|_| ())?;
    if key.public_key().as_ref() != leaf.public_key {
        return Err(());
    }
    let intermediates_der = match certificate_chain_pem {
        Some(chain) => validate_chain(&certificate_der, chain, now)?,
        None => {
            leaf.verify_self_signed()?;
            Vec::new()
        }
    };
    let mut names = leaf.extensions.names;
    if !valid_dns_name(&subject_cn) || names.iter().any(|name| !valid_dns_name(name)) {
        return Err(());
    }
    if names.is_empty() {
        names.push(subject_cn.clone());
    }
    names.sort();
    names.dedup();
    let serial = leaf
        .serial
        .value
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let metadata = MaterialMetadata {
        domain: subject_cn.clone(),
        names,
        subject: format!("CN={subject_cn}"),
        issuer: format!("CN={issuer_cn}"),
        serial,
        not_before: leaf.not_before,
        not_after: leaf.not_after,
        key_algorithm: key_algorithm.to_owned(),
    };
    Ok(ValidatedMaterial {
        metadata,
        certificate_der,
        intermediates_der,
        private_key_der,
    })
}

fn validate_chain(leaf: &[u8], pem_bytes: &[u8], now: i64) -> Result<Vec<Vec<u8>>, ()> {
    if pem_bytes.is_empty() || pem_bytes.len() > MAX_CHAIN_BYTES {
        return Err(());
    }
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut remaining = std::str::from_utf8(pem_bytes).map_err(|_| ())?.trim_ascii();
    let mut chain = Vec::new();
    while !remaining.is_empty() {
        if chain.len() >= MAX_CHAIN_CERTIFICATES || !remaining.starts_with(BEGIN) {
            return Err(());
        }
        let end = remaining.find(END).ok_or(())? + END.len();
        let (block, rest) = remaining.split_at(end);
        let block = pem::parse(block).map_err(|_| ())?;
        if block.contents().len() > MAX_CERTIFICATE_BYTES {
            return Err(());
        }
        chain.push(block.into_contents());
        remaining = rest.trim_ascii();
    }
    let root = chain.last().ok_or(())?;
    let explicit_root = RsaCertificate::parse(root, now)
        .is_ok_and(|cert| cert.extensions.is_ca && cert.verify_self_signed().is_ok());
    let root_der = CertificateDer::from(root.as_slice());
    let private_anchor = explicit_root
        .then(|| webpki::anchor_from_trusted_cert(&root_der).map_err(|_| ()))
        .transpose()?;
    let count = chain.len() - usize::from(explicit_root);
    let intermediates = chain[..count]
        .iter()
        .map(|cert| CertificateDer::from(cert.as_slice()))
        .collect::<Vec<_>>();
    let anchors = private_anchor
        .as_ref()
        .map_or(webpki_roots::TLS_SERVER_ROOTS, std::slice::from_ref);
    let leaf = CertificateDer::from(leaf);
    let certificate = webpki::EndEntityCert::try_from(&leaf).map_err(|_| ())?;
    let time = UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(now).map_err(|_| ())?));
    let path = certificate
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            anchors,
            &intermediates,
            time,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|_| ())?;
    // Reject extras, duplicates and misordered chains. Only send intermediates to clients.
    if !path
        .intermediate_certificates()
        .map(|cert| cert.der())
        .eq(intermediates.iter().cloned())
    {
        return Err(());
    }
    chain.truncate(count);
    Ok(chain)
}
