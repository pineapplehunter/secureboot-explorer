use std::fmt;

use nom::bytes::complete::take;
use nom::number::complete::{le_u16, le_u32, le_u8};
use nom::IResult;

/// TPM algorithm IDs used in the event log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmAlgId {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    Sm3256,
    Null,
    Unknown(u16),
}

impl TpmAlgId {
    pub fn value(self) -> u16 {
        match self {
            TpmAlgId::Sha1 => 0x0004,
            TpmAlgId::Sha256 => 0x000B,
            TpmAlgId::Sha384 => 0x000C,
            TpmAlgId::Sha512 => 0x000D,
            TpmAlgId::Sm3256 => 0x0012,
            TpmAlgId::Null => 0x0010,
            TpmAlgId::Unknown(id) => id,
        }
    }

    pub fn from_id(id: u16) -> Self {
        match id {
            0x0004 => TpmAlgId::Sha1,
            0x000B => TpmAlgId::Sha256,
            0x000C => TpmAlgId::Sha384,
            0x000D => TpmAlgId::Sha512,
            0x0012 => TpmAlgId::Sm3256,
            0x0010 => TpmAlgId::Null,
            _ => TpmAlgId::Unknown(id),
        }
    }

    pub fn digest_size(self) -> Option<usize> {
        match self {
            TpmAlgId::Sha1 => Some(20),
            TpmAlgId::Sha256 => Some(32),
            TpmAlgId::Sha384 => Some(48),
            TpmAlgId::Sha512 => Some(64),
            TpmAlgId::Sm3256 => Some(32),
            TpmAlgId::Null => None,
            TpmAlgId::Unknown(_) => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            TpmAlgId::Sha1 => "sha1",
            TpmAlgId::Sha256 => "sha256",
            TpmAlgId::Sha384 => "sha384",
            TpmAlgId::Sha512 => "sha512",
            TpmAlgId::Sm3256 => "sm3",
            TpmAlgId::Null => "null",
            TpmAlgId::Unknown(_id) => "unknown",
        }
    }
}

impl fmt::Display for TpmAlgId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// TCG event type constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum EventType {
    PrebootCert = 0,
    PostCode = 1,
    Unused = 2,
    NoAction = 3,
    Separator = 4,
    Action = 5,
    EventTag = 6,
    ScrtmContents = 7,
    ScrtmVersion = 8,
    CpuMicrocode = 9,
    PlatformConfigFlags = 10,
    TableOfDevices = 11,
    CompactHash = 12,
    Ipl = 13,
    IplPartitionData = 14,
    NonhostCode = 15,
    NonhostConfig = 16,
    NonhostInfo = 17,
    Unknown(u32),
}

impl EventType {
    pub fn value(self) -> u32 {
        match self {
            EventType::PrebootCert => 0,
            EventType::PostCode => 1,
            EventType::Unused => 2,
            EventType::NoAction => 3,
            EventType::Separator => 4,
            EventType::Action => 5,
            EventType::EventTag => 6,
            EventType::ScrtmContents => 7,
            EventType::ScrtmVersion => 8,
            EventType::CpuMicrocode => 9,
            EventType::PlatformConfigFlags => 10,
            EventType::TableOfDevices => 11,
            EventType::CompactHash => 12,
            EventType::Ipl => 13,
            EventType::IplPartitionData => 14,
            EventType::NonhostCode => 15,
            EventType::NonhostConfig => 16,
            EventType::NonhostInfo => 17,
            EventType::Unknown(v) => v,
        }
    }
}

impl From<u32> for EventType {
    fn from(v: u32) -> Self {
        match v {
            0 => EventType::PrebootCert,
            1 => EventType::PostCode,
            2 => EventType::Unused,
            3 => EventType::NoAction,
            4 => EventType::Separator,
            5 => EventType::Action,
            6 => EventType::EventTag,
            7 => EventType::ScrtmContents,
            8 => EventType::ScrtmVersion,
            9 => EventType::CpuMicrocode,
            10 => EventType::PlatformConfigFlags,
            11 => EventType::TableOfDevices,
            12 => EventType::CompactHash,
            13 => EventType::Ipl,
            14 => EventType::IplPartitionData,
            15 => EventType::NonhostCode,
            16 => EventType::NonhostConfig,
            17 => EventType::NonhostInfo,
            _ => EventType::Unknown(v),
        }
    }
}

/// A digest value from the event log.
#[derive(Debug, Clone, PartialEq)]
pub struct Digest {
    pub alg_id: u16,
    pub value: Vec<u8>,
}

/// Parsed information from the Spec ID Event (first entry).
#[derive(Debug, Clone, PartialEq)]
pub struct SpecIdEvent {
    pub signature: [u8; 16],
    pub platform_class: u32,
    pub spec_version_minor: u8,
    pub spec_version_major: u8,
    pub spec_errata: u8,
    pub uintnsize: u8,
    pub num_algs: u32,
    pub digest_sizes: Vec<(u16, u16)>,
}

/// A single event from a TPM 2.0 boot log.
#[derive(Debug, Clone, PartialEq)]
pub enum BootEvent {
    SpecId(SpecIdEvent),
    PcrEvent {
        pcr_idx: u32,
        event_type: EventType,
        digests: Vec<Digest>,
        event_data: Vec<u8>,
    },
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

const SPEC_ID_SIG: &[u8; 16] = b"Spec ID Event03\0";

/// Parse a u16 LE.
fn parse_u16(input: &[u8]) -> IResult<&[u8], u16> {
    le_u16(input)
}

/// Parse a u32 LE.
fn parse_u32(input: &[u8]) -> IResult<&[u8], u32> {
    le_u32(input)
}

/// Parse a single byte.
fn parse_u8(input: &[u8]) -> IResult<&[u8], u8> {
    le_u8(input)
}

/// Parse a tpm_digest (alg_id + value) given the digest size.
fn parse_digest(input: &[u8], digest_size: usize) -> IResult<&[u8], Digest> {
    let (input, alg_id) = le_u16(input)?;
    let (input, value) = take(digest_size)(input)?;
    Ok((
        input,
        Digest {
            alg_id,
            value: value.to_vec(),
        },
    ))
}

/// Parse the Spec ID event payload (tcg_efi_specid_event_head).
pub fn parse_specid_event(input: &[u8]) -> IResult<&[u8], SpecIdEvent> {
    let (input, signature) = take(16usize)(input)?;
    let sig_arr: [u8; 16] = signature.try_into().unwrap_or([0u8; 16]);
    let (input, platform_class) = le_u32(input)?;
    let (input, spec_version_minor) = le_u8(input)?;
    let (input, spec_version_major) = le_u8(input)?;
    let (input, spec_errata) = le_u8(input)?;
    let (input, uintnsize) = le_u8(input)?;
    let (input, num_algs) = le_u32(input)?;

    let mut remaining = input;
    let mut digest_sizes = Vec::with_capacity(num_algs as usize);
    for _ in 0..num_algs {
        let (rest, alg_id) = le_u16(remaining)?;
        let (rest, dig_size) = le_u16(rest)?;
        digest_sizes.push((alg_id, dig_size));
        remaining = rest;
    }

    Ok((
        remaining,
        SpecIdEvent {
            signature: sig_arr,
            platform_class,
            spec_version_minor,
            spec_version_major,
            spec_errata,
            uintnsize,
            num_algs,
            digest_sizes,
        },
    ))
}

/// Parse the first event (tcg_pcr_event) which contains the Spec ID payload.
pub fn parse_tcg_pcr_event(input: &[u8]) -> IResult<&[u8], BootEvent> {
    let (input, pcr_idx) = le_u32(input)?;
    let (input, event_type) = le_u32(input)?;
    let (input, _digest) = take(20usize)(input)?;
    let (input, event_size) = le_u32(input)?;
    let (input, event_data) = take(event_size as usize)(input)?;

    if pcr_idx == 0 && event_type == 3 && event_data.len() >= 16 && &event_data[..16] == SPEC_ID_SIG
    {
        let (_rest, spec) = parse_specid_event(event_data).map_err(|_| {
            nom::Err::Error(nom::error::Error::new(input, nom::error::ErrorKind::Tag))
        })?;
        Ok((input, BootEvent::SpecId(spec)))
    } else {
        Ok((
            input,
            BootEvent::PcrEvent {
                pcr_idx,
                event_type: EventType::from(event_type),
                digests: vec![Digest {
                    alg_id: TpmAlgId::Sha1.value(),
                    value: _digest.to_vec(),
                }],
                event_data: event_data.to_vec(),
            },
        ))
    }
}

/// Parse a subsequent TPM 2.0 event (tcg_pcr_event2_head).
/// Requires the digest sizes from the Spec ID event.
pub fn parse_tcg_pcr_event2<'a>(
    input: &'a [u8],
    digest_sizes: &[(u16, u16)],
) -> IResult<&'a [u8], BootEvent> {
    let (input, pcr_idx) = le_u32(input)?;
    let (input, event_type) = le_u32(input)?;
    let (input, count) = le_u32(input)?;

    let mut digests = Vec::with_capacity(count as usize);
    let mut remaining = input;

    for _i in 0..count as usize {
        let (rest, alg_id) = le_u16(remaining)?;
        let dig_size = digest_sizes
            .iter()
            .find(|(a, _)| *a == alg_id)
            .map(|(_, s)| *s as usize)
            .unwrap_or(32); // fallback to SHA256 if unknown
        let (rest, value) = take(dig_size)(rest)?;
        digests.push(Digest {
            alg_id,
            value: value.to_vec(),
        });
        remaining = rest;
    }

    let (input, event_size) = le_u32(remaining)?;
    let (input, event_data) = take(event_size as usize)(input)?;

    Ok((
        input,
        BootEvent::PcrEvent {
            pcr_idx,
            event_type: EventType::from(event_type),
            digests,
            event_data: event_data.to_vec(),
        },
    ))
}

/// Parse a complete boot log. Auto-detects TPM 1.2 vs TPM 2.0 by looking
/// at the first event content.
pub fn parse_boot_log(input: &[u8]) -> IResult<&[u8], Vec<BootEvent>> {
    let (rest, first) = parse_tcg_pcr_event(input)?;
    let mut events = Vec::new();

    let digest_sizes = match first {
        BootEvent::SpecId(ref spec) => {
            events.push(BootEvent::SpecId(spec.clone()));
            spec.digest_sizes.clone()
        }
        other @ BootEvent::PcrEvent { .. } => {
            events.push(other);
            vec![(0x0004, 20)]
        }
    };

    let mut remaining = rest;
    while !remaining.is_empty() {
        match parse_tcg_pcr_event2(remaining, &digest_sizes) {
            Ok((rest, event)) => {
                events.push(event);
                remaining = rest;
            }
            Err(nom::Err::Error(_)) | Err(nom::Err::Failure(_)) => break,
            Err(nom::Err::Incomplete(_)) => break,
        }
    }

    Ok((remaining, events))
}

/// Try to detect and skip the linux_efi_tpm_eventlog container header.
pub fn parse_container_header(input: &[u8]) -> IResult<&[u8], Option<(u32, u32, u8)>> {
    if input.len() < 6 {
        return Ok((input, None));
    }
    // The header: size(u32) + final_events_preboot_size(u32) + version(u8) = 9 bytes
    // But the sysfs export omits this header.
    // We try to detect it by checking if the first 4 bytes look like a size
    // and the byte at offset 8 is 0x01 or 0x02 (version).
    // This is heuristic.
    let (rest, size) = le_u32(input)?;
    let (rest, final_size) = le_u32(rest)?;
    let (rest, version) = le_u8(rest)?;

    if (version == 1 || version == 2) && size > 0 && size < 1_000_000 {
        Ok((rest, Some((size, final_size, version))))
    } else {
        Ok((rest, None))
    }
}

impl fmt::Display for BootEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BootEvent::SpecId(spec) => {
                let sig = String::from_utf8_lossy(&spec.signature);
                write!(
                    f,
                    "Spec ID Event: sig={sig}  platform_class={}  spec={}.{} errata={}  uintnsize={}  algs={}",
                    spec.platform_class,
                    spec.spec_version_major,
                    spec.spec_version_minor,
                    spec.spec_errata,
                    spec.uintnsize,
                    spec.num_algs,
                )?;
                for (i, (alg_id, dig_size)) in spec.digest_sizes.iter().enumerate() {
                    let name = TpmAlgId::from_id(*alg_id);
                    write!(
                        f,
                        "\n       alg[{}]: {} (0x{alg_id:04X}) digest_size={dig_size}",
                        i, name
                    )?;
                }
                Ok(())
            }
            BootEvent::PcrEvent {
                pcr_idx,
                event_type,
                digests,
                event_data,
            } => {
                let d_str: Vec<String> = digests
                    .iter()
                    .map(|d| {
                        let name = TpmAlgId::from_id(d.alg_id);
                        format!("{}:{}", name, format_digest(&d.value))
                    })
                    .collect();

                let data_preview: String = if event_data.len() <= 64 {
                    let s = String::from_utf8_lossy(event_data);
                    if s.chars()
                        .all(|c| c.is_ascii_graphic() || c.is_ascii_whitespace() || c == '\0')
                    {
                        s.trim_end_matches('\0').to_string()
                    } else {
                        format!("{} bytes", event_data.len())
                    }
                } else {
                    let s = String::from_utf8_lossy(&event_data[..64]);
                    if s.chars()
                        .all(|c| c.is_ascii_graphic() || c.is_ascii_whitespace())
                    {
                        format!(
                            "\"{}\"... {} bytes",
                            s.trim_end_matches('\0'),
                            event_data.len()
                        )
                    } else {
                        format!("{} bytes", event_data.len())
                    }
                };

                write!(
                    f,
                    "PCR={pcr_idx:02}  type={:<6}({})  digests=[{}]  data={data_preview}",
                    event_type_name(*event_type),
                    event_type.value(),
                    d_str.join(", "),
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Pretty-printing helpers
// ---------------------------------------------------------------------------

pub fn format_digest(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

pub fn event_type_name(et: EventType) -> &'static str {
    match et {
        EventType::PrebootCert => "EV_PREBOOT_CERT",
        EventType::PostCode => "EV_POST_CODE",
        EventType::Unused => "EV_UNUSED",
        EventType::NoAction => "EV_NO_ACTION",
        EventType::Separator => "EV_SEPARATOR",
        EventType::Action => "EV_ACTION",
        EventType::EventTag => "EV_EVENT_TAG",
        EventType::ScrtmContents => "EV_S_CRTM_CONTENTS",
        EventType::ScrtmVersion => "EV_S_CRTM_VERSION",
        EventType::CpuMicrocode => "EV_CPU_MICROCODE",
        EventType::PlatformConfigFlags => "EV_PLATFORM_CONFIG_FLAGS",
        EventType::TableOfDevices => "EV_TABLE_OF_DEVICES",
        EventType::CompactHash => "EV_COMPACT_HASH",
        EventType::Ipl => "EV_IPL",
        EventType::IplPartitionData => "EV_IPL_PARTITION_DATA",
        EventType::NonhostCode => "EV_NONHOST_CODE",
        EventType::NonhostConfig => "EV_NONHOST_CONFIG",
        EventType::NonhostInfo => "EV_NONHOST_INFO",
        EventType::Unknown(_) => "EV_UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_specid_event_data() -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"Spec ID Event03\0");
        buf.extend_from_slice(&0u32.to_le_bytes()); // platform_class
        buf.push(0); // spec_version_minor
        buf.push(2); // spec_version_major
        buf.push(0); // spec_errata
        buf.push(2); // uintnsize
        buf.extend_from_slice(&1u32.to_le_bytes()); // num_algs = 1
        buf.extend_from_slice(&0x000Bu16.to_le_bytes()); // alg_id = SHA256
        buf.extend_from_slice(&32u16.to_le_bytes()); // digest_size = 32
        buf
    }

    fn build_first_event() -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0u32.to_le_bytes()); // pcr_idx = 0
        buf.extend_from_slice(&3u32.to_le_bytes()); // event_type = NO_ACTION
        buf.extend_from_slice(&[0u8; 20]); // digest
        let event_data = build_specid_event_data();
        buf.extend_from_slice(&(event_data.len() as u32).to_le_bytes()); // event_size
        buf.extend_from_slice(&event_data);
        buf
    }

    fn build_event2() -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&1u32.to_le_bytes()); // pcr_idx = 1
        buf.extend_from_slice(&0u32.to_le_bytes()); // event_type = PREBOOT
        buf.extend_from_slice(&1u32.to_le_bytes()); // count = 1
        buf.extend_from_slice(&0x000Bu16.to_le_bytes()); // alg_id = SHA256
        buf.extend_from_slice(&[0xABu8; 32]); // digest
        let event_data = b"hello\0";
        buf.extend_from_slice(&(event_data.len() as u32).to_le_bytes()); // event_size
        buf.extend_from_slice(event_data);
        buf
    }

    #[test]
    fn test_parse_specid_event() {
        let data = build_specid_event_data();
        let (_, spec) = parse_specid_event(&data).unwrap();
        assert_eq!(spec.signature, *b"Spec ID Event03\0");
        assert_eq!(spec.platform_class, 0);
        assert_eq!(spec.spec_version_major, 2);
        assert_eq!(spec.num_algs, 1);
        assert_eq!(spec.digest_sizes, vec![(0x000B, 32)]);
    }

    #[test]
    fn test_parse_first_event() {
        let data = build_first_event();
        let (remaining, event) = parse_tcg_pcr_event(&data).unwrap();
        assert!(remaining.is_empty());
        match event {
            BootEvent::SpecId(spec) => {
                assert_eq!(spec.num_algs, 1);
                assert_eq!(spec.digest_sizes[0], (0x000B, 32));
            }
            other => panic!("expected SpecId, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_full_log() {
        let mut data = build_first_event();
        let e2 = build_event2();
        data.extend_from_slice(&e2);

        let (remaining, events) = parse_boot_log(&data).unwrap();
        assert!(remaining.is_empty());
        assert_eq!(events.len(), 2);

        match &events[0] {
            BootEvent::SpecId(_) => {}
            other => panic!("expected SpecId, got {other:?}"),
        }
        match &events[1] {
            BootEvent::PcrEvent {
                pcr_idx, digests, ..
            } => {
                assert_eq!(*pcr_idx, 1);
                assert_eq!(digests.len(), 1);
                assert_eq!(digests[0].alg_id, 0x000B);
                assert_eq!(digests[0].value, [0xABu8; 32]);
            }
            other => panic!("expected PcrEvent, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_real_boot_log() {
        let data = std::fs::read("/home/takata/tmp/secureboot-explorer/binary_bios_measurements")
            .expect("real bios measurement file");
        let (remaining, events) = parse_boot_log(&data).expect("parse boot log");
        assert!(
            remaining.is_empty(),
            "expected all data consumed, {} bytes left",
            remaining.len()
        );
        assert!(
            events.len() > 1,
            "expected at least 2 events, got {}",
            events.len()
        );
        match &events[0] {
            BootEvent::SpecId(spec) => {
                assert_eq!(spec.num_algs, 1, "expected 1 algorithm");
                assert_eq!(spec.digest_sizes[0], (0x000B, 32), "expected SHA256");
            }
            other => panic!("expected SpecId first event, got {other:?}"),
        }
        for ev in &events[1..] {
            match ev {
                BootEvent::PcrEvent {
                    pcr_idx: _pcr_idx,
                    event_type: _event_type,
                    digests,
                    ..
                } => {
                    assert!(!digests.is_empty(), "empty digests");
                    // All events after the first should have SHA256 digests
                    for d in digests {
                        assert_eq!(d.alg_id, 0x000B, "expected SHA256 alg_id");
                        assert_eq!(d.value.len(), 32, "expected 32-byte digest");
                    }
                }
                BootEvent::SpecId(_) => panic!("SpecId should only be first event"),
            }
        }
    }

    #[test]
    fn test_empty_input_fails() {
        assert!(parse_boot_log(b"").is_err());
    }
}
