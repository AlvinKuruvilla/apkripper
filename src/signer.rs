//! Finds the signing certificates that the APK presents.
//!
//! The signatures are not verified. The hash of the file that a v2 or v3
//! signature covers is compared with the file, which shows edits made after
//! signing unless the editor also replaced the hash. Android refuses an APK
//! whose signature does not match, but it checks only the newest scheme that
//! its version supports. Where that is v2 or v3, the v1 certificate need not
//! belong to the signer, so the certificates are listed from the newest scheme
//! to the oldest:
//! <https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-15.0.0_r1/core/java/android/util/apk/ApkSignatureVerifier.java>

use std::collections::HashSet;

use apkscope::{
    Apk, Platform,
    sign::{self, DigestOutcome, Scheme, Signing, find_end, jar::JarDigest},
    zip::{AndroidReader, records::EocdRecord},
};
use x509_parser::{parse_x509_certificate, prelude::FromDer, x509::X509Name};

use crate::{
    apk,
    output::{Body, Cell, Field, Section},
};

/// The keys that Android publishes for test builds, by the SHA-256 of their
/// certificate. Anyone can sign with them, so they do not identify a signer.
/// Computed from `<name>.x509.pem` in
/// <https://android.googlesource.com/platform/build/+/refs/tags/android-15.0.0_r1/target/product/security/>.
#[rustfmt::skip]
const PUBLIC_KEYS: [(&str, &str); 8] = [
    ("testkey", "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc"),
    ("platform", "c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8"),
    ("shared", "28bbfe4a7b97e74681dc55c2fbb6ccb8d6c74963733f6af6ae74d8c3a6e879fd"),
    ("media", "465983f7791f2abeb43ea2cbdc7f21a8260b72bc08a55c839fc1a43bc741a81e"),
    ("networkstack", "e1dbadce60dc080d15b58a014b0dcf9400e24de23fa00b287a5a982bfebda2ee"),
    ("sdk_sandbox", "abf21f9e2af1d881cc673fddcefa6ed9c269a437bd64b279cf45844cfd589126"),
    ("bluetooth", "a6ccc500ff0e7421200eb66a7fe174ef1b00e52ca91727070cbedf061ff76c35"),
    ("nfc", "fae9122a8721d6e2a196d2224dffcf773c9127e2bb956cbddb40b009192ffdfd"),
];

/// The most signers read per scheme. Android refuses an APK with more in its v1
/// or v2 signature (`MAX_JAR_SIGNERS`, `MAX_V2_SIGNERS`).
const MAX_SIGNERS: usize = 10;

pub struct Certificate {
    pub sha256: String,
    /// The owner's name, or `None` if the certificate cannot be parsed.
    pub subject: Option<String>,
    /// The signature schemes that use this certificate, newest first.
    pub schemes: Vec<&'static str>,
    /// Whether the file still matches the hash in this certificate's v2 or v3
    /// signature. `None` if there is no such signature or its hash cannot be
    /// compared.
    pub unchanged: Option<bool>,
    /// Which of Android's public test keys this is.
    pub public_key: Option<&'static str>,
}

#[derive(Default)]
pub struct Signer {
    pub certificates: Vec<Certificate>,
    pub problems: Vec<String>,
}

impl Certificate {
    fn record(&self) -> Vec<Field> {
        let field = |label, value| Field {
            label,
            value,
            note: None,
        };
        let key = self.public_key;
        let formats: Vec<_> = self.schemes.iter().rev().copied().collect();
        vec![
            Field {
                label: "sha256",
                value: Cell::new(&self.sha256),
                note: key.map(|key| Cell::new(format!("public Android key ({key})"))),
            },
            field("owner", Cell::new(self.subject.as_deref().unwrap_or("?"))),
            field("formats", Cell::new(formats.join(", "))),
            field(
                "file",
                match self.unchanged {
                    Some(true) => Cell::new("unchanged"),
                    Some(false) => Cell::bad("changed after signing"),
                    None => Cell::new("not checked"),
                },
            ),
        ]
    }
}

pub fn read(apk: &Apk<'_>) -> Signer {
    let mut signer = Signer::default();
    let data = without_trailing_bytes(apk);
    // The signed hash covers the file to its last byte.
    let extended = data.len() < apk.zip().data().len();
    match Signing::find(data) {
        Ok(signing) => {
            for (name, scheme) in [
                ("v3.2", Scheme::V32),
                ("v3.1", Scheme::V31),
                ("v3", Scheme::V3),
                ("v2", Scheme::V2),
            ] {
                if let Err(e) = signer.read_scheme(&signing, name, scheme, extended) {
                    signer.problems.push(format!("{name}: {e}"));
                }
            }
        }
        Err(e) => signer.problems.push(format!("signing block: {e}")),
    }
    signer.read_v1(apk);
    signer
}

/// Returns the APK up to the end of its zip end record. Android looks for that
/// record at the very end of the file, as `Signing::find` does, so one byte
/// added after it hides the signing block from both. The certificate still
/// says who signed the file before the byte was added.
fn without_trailing_bytes<'a>(apk: &Apk<'a>) -> &'a [u8] {
    let data = apk.zip().data();
    if find_end(data).is_some() {
        return data;
    }
    let record = apk.zip().eocd();
    let end = record.offset() + EocdRecord::SIZE + usize::from(record.comment_len());
    data.get(..end).unwrap_or(data)
}

impl Signer {
    pub fn section(&self) -> Section {
        let records: Vec<_> = self.certificates.iter().map(Certificate::record).collect();
        let summary = if records.is_empty() { "none" } else { "" };
        Section {
            name: "signer",
            summary: summary.into(),
            body: Body::Records(records),
            problems: self.problems.clone(),
        }
    }

    fn read_scheme(
        &mut self,
        signing: &Signing<'_>,
        name: &'static str,
        scheme: Scheme,
        extended: bool,
    ) -> apkscope::Result<()> {
        let Some(block) = signing.scheme(scheme)? else {
            return Ok(());
        };
        for signer in block.signers()?.take(MAX_SIGNERS) {
            // The first certificate is the signer's own. Any others are the
            // ones that issued it.
            let signer = signer?;
            match signer.certificates().next() {
                Some(certificate) => {
                    let unchanged = if extended {
                        Some(false)
                    } else {
                        matches_hash(signing, &signer)
                    };
                    self.add(name, certificate?.bytes, unchanged);
                }
                None => self.problems.push(format!("{name}: no certificate")),
            }
        }
        Ok(())
    }

    /// Reads the v1 signers. Each has a `<name>.SF` file, with hashes of
    /// `MANIFEST.MF` and of its per-file sections, and a signature of that file
    /// in `<name>.RSA`, `.DSA` or `.EC`. Like Android, this ignores the case of
    /// the names, accepts subfolders of `META-INF/`, and skips signatures
    /// without `MANIFEST.MF`:
    /// <https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-15.0.0_r1/core/java/android/util/jar/StrictJarVerifier.java>
    fn read_v1(&mut self, apk: &Apk<'_>) {
        let files = || {
            apk.zip()
                .entries()
                .filter(|entry| entry.name().starts_with(b"META-INF/"))
                .map(|entry| (entry.name().to_ascii_uppercase(), entry))
        };
        let names: HashSet<_> = files().map(|(name, _)| name).collect();
        if !names.contains(b"META-INF/MANIFEST.MF".as_slice()) {
            return;
        }
        let blocks = files().filter(|(name, _)| {
            [b".RSA".as_slice(), b".DSA", b".EC"]
                .iter()
                .find_map(|extension| name.strip_suffix(*extension))
                .is_some_and(|base| names.contains(&[base, b".SF"].concat()))
        });
        for (_, entry) in blocks.take(MAX_SIGNERS) {
            match apk::read(apk, &entry, AndroidReader::Extraction) {
                Ok(message) => {
                    let certificates = pkcs7_signers(&message).unwrap_or_default();
                    if certificates.is_empty() {
                        let name = entry.name_str();
                        self.problems.push(format!("v1: no certificate in {name}"));
                    }
                    for certificate in certificates {
                        self.add("v1", certificate, None);
                    }
                }
                Err(e) => self.problems.push(format!("v1: {e:#}")),
            }
        }
    }

    fn add(&mut self, scheme: &'static str, certificate: &[u8], unchanged: Option<bool>) {
        let digest = JarDigest::Sha256.compute(certificate);
        let sha256: String = digest
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        if let Some(known) = self.certificates.iter_mut().find(|c| c.sha256 == sha256) {
            if !known.schemes.contains(&scheme) {
                known.schemes.push(scheme);
            }
            // One mismatch is enough to show that the file was edited.
            known.unchanged = match (known.unchanged, unchanged) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (a, b) => a.or(b),
            };
            return;
        }
        let subject = parse_x509_certificate(certificate)
            .ok()
            .map(|(_, parsed)| parsed.subject().to_string());
        let public_key = PUBLIC_KEYS
            .iter()
            .find(|(_, hash)| *hash == sha256)
            .map(|(name, _)| *name);
        self.certificates.push(Certificate {
            sha256,
            subject,
            schemes: vec![scheme],
            unchanged,
            public_key,
        });
    }
}

/// Compares the file with the hash that Android would check for `signer`: the
/// one listed under the same algorithm as its strongest signature.
fn matches_hash(signing: &Signing<'_>, signer: &sign::Signer<'_>) -> Option<bool> {
    let signature = signer.best_signature(Platform::LATEST).ok()??;
    let hash = signer
        .digests()
        .flatten()
        .find(|hash| hash.alg == signature.alg)?;
    match signing.check(&hash, Platform::LATEST)? {
        DigestOutcome::Match => Some(true),
        DigestOutcome::Mismatch { .. } => Some(false),
        DigestOutcome::Uncomputable(_) => None,
    }
}

const INTEGER: u8 = 0x02;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
/// The context-specific tag `[0]`.
const CONTEXT_0: u8 = 0xa0;

/// One DER value.
#[derive(Clone, Copy)]
struct Der<'a> {
    tag: u8,
    content: &'a [u8],
    /// The value with its tag and length.
    whole: &'a [u8],
}

/// Splits `data` into DER values, up to the first that does not fit. BER's
/// indefinite length (first byte 0x80) is not supported.
fn der(mut data: &[u8]) -> impl Iterator<Item = Der<'_>> {
    std::iter::from_fn(move || {
        let (&tag, &first) = (data.first()?, data.get(1)?);
        // A length below 128 is one byte. Otherwise the low bits of the first
        // byte say how many bytes the length takes.
        let (start, len) = match first {
            0..=0x7f => (2, usize::from(first)),
            0x81..=0x84 => {
                let bytes = data.get(2..2 + usize::from(first & 0x7f))?;
                let len = bytes.iter().fold(0, |len, &b| len << 8 | usize::from(b));
                (2 + bytes.len(), len)
            }
            _ => return None,
        };
        let (whole, rest) = data.split_at_checked(start + len)?;
        data = rest;
        Some(Der {
            tag,
            content: &whole[start..],
            whole,
        })
    })
}

/// The `n`th value with `tag` inside `parent`, counted from 0.
fn child(parent: Der<'_>, tag: u8, n: usize) -> Option<Der<'_>> {
    der(parent.content).filter(|value| value.tag == tag).nth(n)
}

/// Returns the signers' certificates from a PKCS #7 `SignedData` message
/// (RFC 2315, sections 7 and 9):
///
/// ```text
/// SEQUENCE                    ContentInfo
///   OBJECT IDENTIFIER
///   [0]
///     SEQUENCE                SignedData
///       INTEGER, SET, SEQUENCE
///       [0]                   certificates
///       [1]                   revocation lists, optional
///       SET                   signerInfos
///         SEQUENCE            SignerInfo, one per signer
///           INTEGER
///           SEQUENCE
///             SEQUENCE        issuer name
///             INTEGER         serial number
/// ```
///
/// The message can also hold certificates of no signer, such as the issuer's.
/// A signer's is the one with the issuer name and serial number in its
/// `SignerInfo`. Android uses the first `SignerInfo` whose signature matches.
/// Signatures are not verified here, so every signer's certificate is returned.
fn pkcs7_signers(message: &[u8]) -> Option<Vec<&[u8]>> {
    let info = der(message).next()?;
    let data = child(child(info, CONTEXT_0, 0)?, SEQUENCE, 0)?;
    let certificates = child(data, CONTEXT_0, 0)?;
    let signers = child(data, SET, 1)?;
    let wanted: Vec<_> = der(signers.content)
        .take(MAX_SIGNERS)
        .filter_map(|signer| {
            let id = child(signer, SEQUENCE, 0)?;
            Some((child(id, SEQUENCE, 0)?.whole, child(id, INTEGER, 0)?.whole))
        })
        .collect();
    let found = wanted.into_iter().filter_map(|(issuer, serial)| {
        der(certificates.content).find(|certificate| {
            // The signed part holds an optional version inside a `[0]`, the
            // serial number, the signature algorithm and the issuer name.
            // Looking them up by tag works with or without the version.
            child(*certificate, SEQUENCE, 0).is_some_and(|signed| {
                child(signed, SEQUENCE, 1).is_some_and(|found| same_name(found.whole, issuer))
                    && child(signed, INTEGER, 0).is_some_and(|found| found.whole == serial)
            })
        })
    });
    Some(found.map(|certificate| certificate.whole).collect())
}

/// Whether two DER-encoded names have the same text, ignoring case and extra
/// spaces, as Java's `X500Name.equals` does. The bytes can differ for the same
/// signer: some signing tools copy a UTF8String from the certificate into
/// `SignerInfo` as a PrintableString.
fn same_name(a: &[u8], b: &[u8]) -> bool {
    let text = |name| {
        let (_, name) = X509Name::from_der(name).ok()?;
        let lower = name.to_string().to_lowercase();
        Some(lower.split_whitespace().collect::<Vec<_>>().join(" "))
    };
    a == b || text(a).is_some_and(|a| Some(a) == text(b))
}
