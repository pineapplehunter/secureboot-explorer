use std::fmt;
use std::str::FromStr;

use nom::IResult;
use nom::Parser;
use nom::bytes::complete::take;
use nom::number::complete::le_u32;

/// Hash algorithms known to the Linux kernel for IMA/TPM measurements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    Md4,
    Md5,
    Sha1,
    RipeMd160,
    Sha256,
    Sha384,
    Sha512,
    Sha224,
    RipeMd128,
    RipeMd256,
    RipeMd320,
    Wp256,
    Wp384,
    Wp512,
    Tgr128,
    Tgr160,
    Tgr192,
    Sm3256,
    Streebog256,
    Streebog512,
    Sha3256,
    Sha3384,
    Sha3512,
}

impl HashAlgorithm {
    pub fn digest_size(self) -> usize {
        match self {
            HashAlgorithm::Md4 => 16,
            HashAlgorithm::Md5 => 16,
            HashAlgorithm::Sha1 => 20,
            HashAlgorithm::RipeMd160 => 20,
            HashAlgorithm::Sha256 => 32,
            HashAlgorithm::Sha384 => 48,
            HashAlgorithm::Sha512 => 64,
            HashAlgorithm::Sha224 => 28,
            HashAlgorithm::RipeMd128 => 16,
            HashAlgorithm::RipeMd256 => 32,
            HashAlgorithm::RipeMd320 => 40,
            HashAlgorithm::Wp256 => 32,
            HashAlgorithm::Wp384 => 48,
            HashAlgorithm::Wp512 => 64,
            HashAlgorithm::Tgr128 => 16,
            HashAlgorithm::Tgr160 => 20,
            HashAlgorithm::Tgr192 => 24,
            HashAlgorithm::Sm3256 => 32,
            HashAlgorithm::Streebog256 => 32,
            HashAlgorithm::Streebog512 => 64,
            HashAlgorithm::Sha3256 => 32,
            HashAlgorithm::Sha3384 => 48,
            HashAlgorithm::Sha3512 => 64,
        }
    }

    /// All known algorithm names matching the kernel's `hash_algo_name[]`.
    pub const ALL: &'static [&'static str] = &[
        "md4",
        "md5",
        "sha1",
        "rmd160",
        "sha256",
        "sha384",
        "sha512",
        "sha224",
        "rmd128",
        "rmd256",
        "rmd320",
        "wp256",
        "wp384",
        "wp512",
        "tgr128",
        "tgr160",
        "tgr192",
        "sm3",
        "streebog256",
        "streebog512",
        "sha3-256",
        "sha3-384",
        "sha3-512",
    ];
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            HashAlgorithm::Md4 => "md4",
            HashAlgorithm::Md5 => "md5",
            HashAlgorithm::Sha1 => "sha1",
            HashAlgorithm::RipeMd160 => "rmd160",
            HashAlgorithm::Sha256 => "sha256",
            HashAlgorithm::Sha384 => "sha384",
            HashAlgorithm::Sha512 => "sha512",
            HashAlgorithm::Sha224 => "sha224",
            HashAlgorithm::RipeMd128 => "rmd128",
            HashAlgorithm::RipeMd256 => "rmd256",
            HashAlgorithm::RipeMd320 => "rmd320",
            HashAlgorithm::Wp256 => "wp256",
            HashAlgorithm::Wp384 => "wp384",
            HashAlgorithm::Wp512 => "wp512",
            HashAlgorithm::Tgr128 => "tgr128",
            HashAlgorithm::Tgr160 => "tgr160",
            HashAlgorithm::Tgr192 => "tgr192",
            HashAlgorithm::Sm3256 => "sm3",
            HashAlgorithm::Streebog256 => "streebog256",
            HashAlgorithm::Streebog512 => "streebog512",
            HashAlgorithm::Sha3256 => "sha3-256",
            HashAlgorithm::Sha3384 => "sha3-384",
            HashAlgorithm::Sha3512 => "sha3-512",
        };
        f.write_str(s)
    }
}

impl FromStr for HashAlgorithm {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "md4" => Ok(HashAlgorithm::Md4),
            "md5" => Ok(HashAlgorithm::Md5),
            "sha1" => Ok(HashAlgorithm::Sha1),
            "rmd160" => Ok(HashAlgorithm::RipeMd160),
            "sha256" => Ok(HashAlgorithm::Sha256),
            "sha384" => Ok(HashAlgorithm::Sha384),
            "sha512" => Ok(HashAlgorithm::Sha512),
            "sha224" => Ok(HashAlgorithm::Sha224),
            "rmd128" => Ok(HashAlgorithm::RipeMd128),
            "rmd256" => Ok(HashAlgorithm::RipeMd256),
            "rmd320" => Ok(HashAlgorithm::RipeMd320),
            "wp256" => Ok(HashAlgorithm::Wp256),
            "wp384" => Ok(HashAlgorithm::Wp384),
            "wp512" => Ok(HashAlgorithm::Wp512),
            "tgr128" => Ok(HashAlgorithm::Tgr128),
            "tgr160" => Ok(HashAlgorithm::Tgr160),
            "tgr192" => Ok(HashAlgorithm::Tgr192),
            "sm3" => Ok(HashAlgorithm::Sm3256),
            "streebog256" => Ok(HashAlgorithm::Streebog256),
            "streebog512" => Ok(HashAlgorithm::Streebog512),
            "sha3-256" => Ok(HashAlgorithm::Sha3256),
            "sha3-384" => Ok(HashAlgorithm::Sha3384),
            "sha3-512" => Ok(HashAlgorithm::Sha3512),
            _ => Err(format!(
                "unknown hash algorithm {s:?}, expected one of: {}",
                HashAlgorithm::ALL.join(", ")
            )),
        }
    }
}

/// A single IMA measurement entry.
#[derive(Debug, Clone, PartialEq)]
pub struct MeasurementEntry {
    pub pcr: u32,
    pub digest: Vec<u8>,
    pub template_name: String,
    pub template_data: Vec<u8>,
}

impl fmt::Display for MeasurementEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fields = decode_template_data(&self.template_data, &self.template_name);
        let field_str = match &fields {
            Ok(fields) => fields
                .iter()
                .map(|f| match &f.parsed {
                    ParsedField::DigestWithAlgo { algo, digest } => {
                        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                        format!("d-ng({algo}:{hex})")
                    }
                    ParsedField::DigestWithTypeAndAlgo {
                        digest_type,
                        algo,
                        digest,
                    } => {
                        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                        format!("d-ngv2({digest_type}:{algo}:{hex})")
                    }
                    ParsedField::EventName(name) => format!("n-ng({name})"),
                    ParsedField::RawHex(data) => {
                        let preview: String =
                            data.iter().take(8).map(|b| format!("{b:02x}")).collect();
                        format!("buf({preview}... {} bytes)", data.len())
                    }
                    ParsedField::LegacyDigest(d) => {
                        let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
                        format!("d({hex})")
                    }
                    ParsedField::LegacyName(n) => format!("n({n})"),
                })
                .collect::<Vec<_>>()
                .join(", "),
            Err(_) => format!("{} bytes raw", self.template_data.len()),
        };

        let d_hex: String = self.digest.iter().map(|b| format!("{b:02x}")).collect();
        write!(
            f,
            "PCR={:2}  template={:<8}  digest={}  fields: {}",
            self.pcr, self.template_name, d_hex, field_str,
        )
    }
}

/// Parse a PCR index (u32 LE).
pub fn parse_pcr(input: &[u8]) -> IResult<&[u8], u32> {
    le_u32(input)
}

/// Parse template digest (raw bytes).
pub fn parse_digest(input: &[u8], size: usize) -> IResult<&[u8], Vec<u8>> {
    let (input, data) = take(size)(input)?;
    Ok((input, data.to_vec()))
}

/// Parse template name: u32 LE length + bytes.
pub fn parse_template_name(input: &[u8]) -> IResult<&[u8], String> {
    let (input, len) = le_u32(input)?;
    let (input, bytes) = take(len as usize)(input)?;
    let name = String::from_utf8_lossy(bytes).to_string();
    Ok((input, name))
}

/// Parse template data length + raw data for non-"ima" templates.
/// Returns the raw template data bytes (without the length prefix).
pub fn parse_template_data(input: &[u8]) -> IResult<&[u8], Vec<u8>> {
    let (input, len) = le_u32(input)?;
    let (input, data) = take(len as usize)(input)?;
    Ok((input, data.to_vec()))
}

/// A decoded template field.
#[derive(Debug, Clone, PartialEq)]
pub struct TemplateField {
    pub raw: Vec<u8>,
    pub parsed: ParsedField,
}

/// Decoded representation of a template field.
#[derive(Debug, Clone, PartialEq)]
pub enum ParsedField {
    DigestWithAlgo {
        algo: String,
        digest: Vec<u8>,
    },
    DigestWithTypeAndAlgo {
        digest_type: String,
        algo: String,
        digest: Vec<u8>,
    },
    EventName(String),
    RawHex(Vec<u8>),
    LegacyDigest(Vec<u8>),
    LegacyName(String),
}

impl fmt::Display for ParsedField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParsedField::DigestWithAlgo { algo, digest } => {
                let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                write!(f, "d-ng({algo}:{hex})")
            }
            ParsedField::DigestWithTypeAndAlgo {
                digest_type,
                algo,
                digest,
            } => {
                let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                write!(f, "d-ngv2({digest_type}:{algo}:{hex})")
            }
            ParsedField::EventName(name) => write!(f, "n-ng({name})"),
            ParsedField::RawHex(data) => {
                let preview: String = data.iter().take(8).map(|b| format!("{b:02x}")).collect();
                write!(f, "buf({preview}... {} bytes)", data.len())
            }
            ParsedField::LegacyDigest(d) => {
                let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
                write!(f, "d({hex})")
            }
            ParsedField::LegacyName(n) => write!(f, "n({n})"),
        }
    }
}

/// Field IDs for each known template.
pub fn template_field_ids(name: &str) -> &[&str] {
    match name {
        "ima" => &["d", "n"],
        "ima-ng" => &["d-ng", "n-ng"],
        "ima-sig" => &["d-ng", "n-ng", "sig"],
        "ima-ngv2" => &["d-ngv2", "n-ng"],
        "ima-sigv2" => &["d-ngv2", "n-ng", "sig"],
        "ima-buf" => &["d-ng", "n-ng", "buf"],
        "ima-modsig" => &["d-ng", "n-ng", "sig", "d-modsig", "modsig"],
        "evm-sig" => &[
            "d-ng",
            "n-ng",
            "evmsig",
            "xattrnames",
            "xattrlengths",
            "xattrvalues",
            "iuid",
            "igid",
            "imode",
        ],
        _ => &[],
    }
}

/// Decode a digest-with-algo field: "<algo>:\0<digest>"
fn decode_digest_with_algo(data: &[u8]) -> ParsedField {
    let null_pos = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let algo = String::from_utf8_lossy(&data[..null_pos])
        .trim_end_matches(':')
        .to_string();
    let digest = if null_pos + 1 < data.len() {
        data[null_pos + 1..].to_vec()
    } else {
        vec![]
    };
    ParsedField::DigestWithAlgo { algo, digest }
}

/// Decode a digest-with-type-and-algo field: "<type>:\0<algo>:\0<digest>"
fn decode_digest_with_type_and_algo(data: &[u8]) -> ParsedField {
    let parts: Vec<&[u8]> = data.splitn(3, |&b| b == 0).collect();
    if parts.len() >= 3 {
        let digest_type = String::from_utf8_lossy(parts[0])
            .trim_end_matches(':')
            .to_string();
        let algo = String::from_utf8_lossy(parts[1])
            .trim_end_matches(':')
            .to_string();
        let digest = parts[2].to_vec();
        ParsedField::DigestWithTypeAndAlgo {
            digest_type,
            algo,
            digest,
        }
    } else {
        ParsedField::RawHex(data.to_vec())
    }
}

/// Decode a single field's content by field ID.
fn decode_field(data: &[u8], field_id: &str) -> ParsedField {
    match field_id {
        "d-ng" | "d-modsig" => decode_digest_with_algo(data),
        "d-ngv2" => decode_digest_with_type_and_algo(data),
        "n-ng" => ParsedField::EventName(
            String::from_utf8_lossy(data)
                .trim_end_matches('\0')
                .to_string(),
        ),
        _ => ParsedField::RawHex(data.to_vec()),
    }
}

/// Parse fields from raw template data using known field IDs.
/// Each field is: u32 LE length + data bytes.
/// Returns parsed fields and the number of bytes consumed.
pub fn parse_fields<'a>(
    input: &'a [u8],
    field_ids: &[&str],
) -> IResult<&'a [u8], Vec<TemplateField>> {
    let mut remaining = input;
    let mut fields = Vec::with_capacity(field_ids.len());

    for &fid in field_ids {
        let (rest, len) = le_u32(remaining)?;
        let (rest, data) = take(len as usize)(rest)?;
        let parsed = decode_field(data, fid);
        fields.push(TemplateField {
            raw: data.to_vec(),
            parsed,
        });
        remaining = rest;
    }

    Ok((remaining, fields))
}

/// Decode raw template data bytes into decoded fields for a known template.
/// This is a convenience wrapper that copies the data.
pub fn decode_template_data<'a>(
    data: &'a [u8],
    template_name: &str,
) -> Result<Vec<TemplateField>, nom::Err<nom::error::Error<&'a [u8]>>> {
    let field_ids = template_field_ids(template_name);
    let (_remaining, fields) = parse_fields(data, field_ids)?;
    Ok(fields)
}

/// Parse a full measurement entry.
/// For legacy "ima" template, there is no template_data_len prefix.
pub fn parse_entry(input: &[u8], algo: HashAlgorithm) -> IResult<&[u8], MeasurementEntry> {
    let digest_size = algo.digest_size();
    let (input, pcr) = parse_pcr(input)?;
    let (input, digest) = parse_digest(input, digest_size)?;
    let (input, template_name) = parse_template_name(input)?;

    if template_name == "ima" {
        // Legacy "ima" template: no data_len, fields without length prefix
        // "d": 20 raw digest bytes, "n": null-terminated string
        let (input, legacy_digest) = take(20usize)(input)?;
        let (input, name_bytes) = take(255usize)(input)?;
        let name_end = name_bytes.iter().position(|&b| b == 0).unwrap_or(255);
        let _event_name = String::from_utf8_lossy(&name_bytes[..name_end]).to_string();

        let mut raw_data = Vec::new();
        raw_data.extend_from_slice(legacy_digest);
        // Store null-terminated string as-is
        raw_data.extend_from_slice(&name_bytes[..=name_end]);

        let entry = MeasurementEntry {
            pcr,
            digest,
            template_name,
            template_data: raw_data,
        };
        Ok((input, entry))
    } else {
        let (input, raw_data) = parse_template_data(input)?;
        let entry = MeasurementEntry {
            pcr,
            digest,
            template_name,
            template_data: raw_data,
        };
        Ok((input, entry))
    }
}

/// Check whether input starts with an ima_kexec_hdr (version=1).
/// If so, skip it; otherwise parse as plain entries.
pub fn skip_kexec_header(input: &[u8]) -> IResult<&[u8], Option<(u64, u64)>> {
    use nom::number::complete::le_u16;
    use nom::number::complete::le_u64;

    if input.len() < 24 {
        return Ok((input, None));
    }

    let res: IResult<&[u8], (u16, u16, u32, u64, u64)> =
        (le_u16, le_u16, le_u32, le_u64, le_u64).parse(input);

    match res {
        Ok((rest, (_ver, _r0, _r1, buf_size, count))) if _ver == 1 && count > 0 => {
            Ok((rest, Some((buf_size, count))))
        }
        _ => Ok((input, None)),
    }
}

/// Parse multiple entries from a byte slice.
pub fn parse_all_entries(
    input: &[u8],
    algo: HashAlgorithm,
) -> IResult<&[u8], Vec<MeasurementEntry>> {
    use nom::multi::many0;
    let mut parser = many0(|i| parse_entry(i, algo));
    parser.parse(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ima_ng_entry() -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&10u32.to_le_bytes());
        buf.extend_from_slice(&[0xAAu8; 20]);
        buf.extend_from_slice(&6u32.to_le_bytes());
        buf.extend_from_slice(b"ima-ng");

        let dng_content = b"sha256:\0";
        let dng_digest = [0xBBu8; 32];
        let dng_len = (dng_content.len() + dng_digest.len()) as u32;
        let nng_content = b"boot_aggregate\0";
        let nng_len = nng_content.len() as u32;

        let mut tdata = Vec::new();
        tdata.extend_from_slice(&dng_len.to_le_bytes());
        tdata.extend_from_slice(dng_content);
        tdata.extend_from_slice(&dng_digest);
        tdata.extend_from_slice(&nng_len.to_le_bytes());
        tdata.extend_from_slice(nng_content);

        buf.extend_from_slice(&(tdata.len() as u32).to_le_bytes());
        buf.extend_from_slice(&tdata);
        buf
    }

    #[test]
    fn test_parse_pcr() {
        let (_, pcr) = parse_pcr(&42u32.to_le_bytes()).unwrap();
        assert_eq!(pcr, 42);
    }

    #[test]
    fn test_parse_pcr_from_entry() {
        let e = build_ima_ng_entry();
        let (r, pcr) = parse_pcr(&e).unwrap();
        assert_eq!(pcr, 10);
        assert_eq!(r.len(), e.len() - 4);
    }

    #[test]
    fn test_parse_digest_sha1() {
        let d = [0x12u8; 20];
        let (_, parsed) = parse_digest(&d, 20).unwrap();
        assert_eq!(parsed, d);
    }

    #[test]
    fn test_parse_digest_sha256() {
        let d = [0x34u8; 32];
        let (_, parsed) = parse_digest(&d, 32).unwrap();
        assert_eq!(parsed, d);
    }

    #[test]
    fn test_parse_template_name() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&6u32.to_le_bytes());
        buf.extend_from_slice(b"ima-ng");
        let (_, name) = parse_template_name(&buf).unwrap();
        assert_eq!(name, "ima-ng");
    }

    #[test]
    fn test_parse_ima_ng_entry_all_fields() {
        let entry = build_ima_ng_entry();
        let (_, me) = parse_entry(&entry, HashAlgorithm::Sha1).unwrap();

        assert_eq!(me.pcr, 10);
        assert_eq!(me.digest, [0xAAu8; 20]);
        assert_eq!(me.template_name, "ima-ng");
        assert_eq!(me.template_data.len(), 63);

        let fields = decode_template_data(&me.template_data, &me.template_name).unwrap();
        assert_eq!(fields.len(), 2);

        match &fields[0].parsed {
            ParsedField::DigestWithAlgo { algo, digest } => {
                assert_eq!(algo, "sha256");
                assert_eq!(digest.len(), 32);
                assert_eq!(digest, &[0xBBu8; 32]);
            }
            other => panic!("expected DigestWithAlgo, got {other:?}"),
        }

        match &fields[1].parsed {
            ParsedField::EventName(name) => assert_eq!(name, "boot_aggregate"),
            other => panic!("expected EventName, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_ima_buf_entry() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&10u32.to_le_bytes());
        buf.extend_from_slice(&[0xCCu8; 20]);
        buf.extend_from_slice(&7u32.to_le_bytes());
        buf.extend_from_slice(b"ima-buf");

        let dng_content = b"sha256:\0";
        let dng_digest = [0xDDu8; 32];
        let dng_len = (dng_content.len() + dng_digest.len()) as u32;
        let nng_content = b"init_module\0";
        let nng_len = nng_content.len() as u32;
        let buf_content = [0xEEu8; 60];
        let buf_len = buf_content.len() as u32;

        let mut tdata = Vec::new();
        tdata.extend_from_slice(&dng_len.to_le_bytes());
        tdata.extend_from_slice(dng_content);
        tdata.extend_from_slice(&dng_digest);
        tdata.extend_from_slice(&nng_len.to_le_bytes());
        tdata.extend_from_slice(nng_content);
        tdata.extend_from_slice(&buf_len.to_le_bytes());
        tdata.extend_from_slice(&buf_content);

        buf.extend_from_slice(&(tdata.len() as u32).to_le_bytes());
        buf.extend_from_slice(&tdata);

        let (_, me) = parse_entry(&buf, HashAlgorithm::Sha1).unwrap();
        assert_eq!(me.template_name, "ima-buf");
        let fields = decode_template_data(&me.template_data, &me.template_name).unwrap();
        assert_eq!(fields.len(), 3);
        match &fields[2].parsed {
            ParsedField::RawHex(d) => assert_eq!(d.len(), 60),
            other => panic!("expected RawHex, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_real_measurements() {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let file_path = manifest_dir.join("../binary_runtime_measurements");
        if !file_path.exists() {
            eprintln!("skipping: binary_runtime_measurements not found");
            return;
        }
        let data = std::fs::read(&file_path).expect("real measurement file");
        let (remaining, entries) =
            parse_all_entries(&data, HashAlgorithm::Sha1).expect("parse real file");
        assert!(
            remaining.is_empty(),
            "expected all data consumed, {} bytes left",
            remaining.len()
        );
        assert_eq!(entries.len(), 296, "expected 296 entries");
        assert_eq!(entries[0].template_name, "ima-ng");
        assert_eq!(entries[1].template_name, "ima-buf");
        assert_eq!(entries[0].pcr, 10);
    }

    #[test]
    fn test_parse_real_sha256() {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let file_path = manifest_dir.join("../binary_runtime_measurements_sha256");
        if !file_path.exists() {
            eprintln!("skipping: binary_runtime_measurements_sha256 not found");
            return;
        }
        let data = std::fs::read(&file_path).expect("real sha256 measurement file");
        let (remaining, entries) =
            parse_all_entries(&data, HashAlgorithm::Sha256).expect("parse sha256 file");
        assert!(
            remaining.is_empty(),
            "expected all data consumed, {} bytes left",
            remaining.len()
        );
        assert!(!entries.is_empty(), "expected at least one entry");
        assert_eq!(entries[0].pcr, 10);
        assert!(
            entries.iter().any(|entry| entry.template_name == "ima-ng"),
            "expected at least one ima-ng entry"
        );
        assert!(
            entries.iter().any(|entry| entry.template_name == "ima-buf"),
            "expected at least one ima-buf entry"
        );
    }

    #[test]
    fn test_decode_fields_real_entry() {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let file_path = manifest_dir.join("../binary_runtime_measurements");
        if !file_path.exists() {
            eprintln!("skipping: binary_runtime_measurements not found");
            return;
        }
        let data = std::fs::read(&file_path).expect("real measurement file");
        let (_, entries) = parse_all_entries(&data, HashAlgorithm::Sha1).expect("parse");
        let fields = decode_template_data(&entries[0].template_data, "ima-ng")
            .expect("decode ima-ng fields");
        assert_eq!(fields.len(), 2);
        match &fields[0].parsed {
            ParsedField::DigestWithAlgo { algo, digest } => {
                assert_eq!(algo, "sha256");
                assert_eq!(digest.len(), 32);
            }
            other => panic!("expected DigestWithAlgo, got {other:?}"),
        }
        match &fields[1].parsed {
            ParsedField::EventName(name) => assert_eq!(name, "boot_aggregate"),
            other => panic!("expected EventName, got {other:?}"),
        }
    }

    #[test]
    fn test_empty_input_fails() {
        assert!(parse_entry(b"", HashAlgorithm::Sha1).is_err());
    }
}
