//! Format-agnostic static triage for PE, ELF and Mach-O files.
//! Read-only: parses headers and computes byte statistics. Never executes the input.
use goblin::elf::section_header::{SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS};
use goblin::elf::Elf;
use goblin::mach::{Mach, MachO};
use goblin::pe::PE;
use goblin::Object;
use md5::{Digest, Md5};
use serde_json::{json, Value};

const MAX_LISTED: usize = 2000;
const HIGH_ENTROPY: f64 = 7.2;
const MIN_ENTROPY_SAMPLE: usize = 4096;
const PE_EXECUTE: u32 = 0x2000_0000;
const PE_WRITE: u32 = 0x8000_0000;
const MACH_PROT_WRITE: u32 = 0x2;
const MACH_PROT_EXECUTE: u32 = 0x4;

/// Shannon entropy in bits per byte (0.0 ..= 8.0).
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

fn slice(bytes: &[u8], offset: usize, size: usize) -> &[u8] {
    let start = offset.min(bytes.len());
    let end = offset.saturating_add(size).min(bytes.len());
    &bytes[start..end]
}

struct Section {
    name: String,
    offset: usize,
    size: usize,
    address: u64,
    executable: bool,
    writable: bool,
}

fn section_json(bytes: &[u8], s: &Section) -> Value {
    let data = slice(bytes, s.offset, s.size);
    let e = entropy(data);
    let mut flags = Vec::new();
    if s.executable && s.writable {
        flags.push("writable_and_executable");
    }
    if data.len() >= MIN_ENTROPY_SAMPLE && e >= HIGH_ENTROPY {
        flags.push("high_entropy");
    }
    json!({"name":s.name,"file_offset":format!("0x{:X}",s.offset),"file_size":s.size,
        "virtual_address":format!("0x{:X}",s.address),"entropy":round3(e),
        "executable":s.executable,"writable":s.writable,"flags":flags})
}

fn strip_library_extension(lib: &str) -> String {
    let lower = lib.to_ascii_lowercase();
    for ext in [".dll", ".ocx", ".sys"] {
        if let Some(stem) = lower.strip_suffix(ext) {
            return stem.to_string();
        }
    }
    lower
}

/// imphash as popularised by Mandiant: MD5 over "library.function" pairs in table order.
fn imphash(imports: &[(String, String)]) -> String {
    let joined = imports
        .iter()
        .map(|(lib, name)| {
            format!(
                "{}.{}",
                strip_library_extension(lib),
                name.to_ascii_lowercase()
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("{:x}", Md5::digest(joined.as_bytes()))
}

fn finish(
    format: &str,
    bytes: &[u8],
    architecture: String,
    entry: Option<u64>,
    sections: &[Section],
    imports: Vec<Value>,
    extra: Value,
) -> Value {
    let entry_section = entry.and_then(|e| {
        sections
            .iter()
            .find(|s| s.size > 0 && e >= s.address && e < s.address.saturating_add(s.size as u64))
            .map(|s| s.name.clone())
    });
    let listed: Vec<Value> = imports.iter().take(MAX_LISTED).cloned().collect();
    let mut out = json!({
        "format": format,
        "architecture": architecture,
        "size_bytes": bytes.len(),
        "entropy": round3(entropy(bytes)),
        "entry_point": entry.map(|e| format!("0x{e:X}")),
        "entry_section": entry_section,
        "sections": sections.iter().map(|s| section_json(bytes, s)).collect::<Vec<_>>(),
        "imports_count": imports.len(),
        "imports": listed,
        "imports_truncated": imports.len() > MAX_LISTED,
        "limitations": [
            "Static header and byte statistics only; the file was not executed",
            "High entropy may indicate compression or encryption, not necessarily malicious content",
            "Import names show referenced APIs, not confirmed behaviour",
        ],
    });
    if let (Some(obj), Some(extra)) = (out.as_object_mut(), extra.as_object()) {
        for (k, v) in extra {
            obj.insert(k.clone(), v.clone());
        }
    }
    out
}

fn pe_summary(bytes: &[u8], pe: &PE<'_>) -> Value {
    let sections: Vec<Section> = pe
        .sections
        .iter()
        .map(|s| Section {
            name: s.name().unwrap_or("?").to_string(),
            offset: s.pointer_to_raw_data as usize,
            size: s.size_of_raw_data as usize,
            address: s.virtual_address as u64,
            executable: s.characteristics & PE_EXECUTE != 0,
            writable: s.characteristics & PE_WRITE != 0,
        })
        .collect();
    let named: Vec<(String, String)> = pe
        .imports
        .iter()
        .map(|i| {
            let name = if i.name.starts_with("ORDINAL ") {
                format!("ord{}", i.ordinal)
            } else {
                i.name.to_string()
            };
            (i.dll.to_string(), name)
        })
        .collect();
    let imports: Vec<Value> = pe
        .imports
        .iter()
        .map(|i| json!({"library":i.dll,"name":i.name,"ordinal":i.ordinal}))
        .collect();
    let end = pe
        .sections
        .iter()
        .map(|s| (s.pointer_to_raw_data as usize).saturating_add(s.size_of_raw_data as usize))
        .max()
        .unwrap_or(0);
    let overlay = if end < bytes.len() {
        let data = slice(bytes, end, bytes.len() - end);
        json!({"file_offset":format!("0x{end:X}"),"size":data.len(),"entropy":round3(entropy(data))})
    } else {
        Value::Null
    };
    let arch = if pe.is_64 { "x64" } else { "x86" };
    let extra = json!({
        "imphash": if named.is_empty() { Value::Null } else { json!(imphash(&named)) },
        "overlay": overlay,
        "timestamp_utc_untrusted": chrono::DateTime::from_timestamp(
            pe.header.coff_header.time_date_stamp as i64, 0).map(|t| t.to_rfc3339()),
    });
    finish(
        "PE",
        bytes,
        arch.into(),
        Some(pe.entry as u64),
        &sections,
        imports,
        extra,
    )
}

fn elf_summary(bytes: &[u8], elf: &Elf<'_>) -> Value {
    let sections: Vec<Section> = elf
        .section_headers
        .iter()
        .filter(|sh| sh.sh_type != SHT_NOBITS)
        .map(|sh| Section {
            name: elf
                .shdr_strtab
                .get_at(sh.sh_name)
                .unwrap_or("?")
                .to_string(),
            offset: sh.sh_offset as usize,
            size: sh.sh_size as usize,
            address: sh.sh_addr,
            executable: sh.sh_flags & u64::from(SHF_EXECINSTR) != 0,
            writable: sh.sh_flags & u64::from(SHF_WRITE) != 0,
        })
        .collect();
    let imports: Vec<Value> = elf
        .dynsyms
        .iter()
        .filter(|sym| sym.is_import())
        .filter_map(|sym| elf.dynstrtab.get_at(sym.st_name))
        .map(|name| json!({"name": name}))
        .collect();
    let libraries: Vec<&str> = elf.libraries.clone();
    let arch = goblin::elf::header::machine_to_str(elf.header.e_machine).to_string();
    let extra = json!({ "libraries": libraries });
    finish(
        "ELF",
        bytes,
        arch,
        Some(elf.entry),
        &sections,
        imports,
        extra,
    )
}

fn mach_summary(bytes: &[u8], m: &MachO<'_>) -> Value {
    let mut sections = Vec::new();
    for seg in m.segments.iter() {
        let Ok(secs) = seg.sections() else {
            continue;
        };
        for (sec, _) in secs {
            let name = String::from_utf8_lossy(&sec.sectname)
                .trim_end_matches('\0')
                .to_string();
            sections.push(Section {
                name,
                offset: sec.offset as usize,
                size: sec.size as usize,
                address: sec.addr,
                executable: seg.initprot & MACH_PROT_EXECUTE != 0,
                writable: seg.initprot & MACH_PROT_WRITE != 0,
            });
        }
    }
    let imports: Vec<Value> = m
        .imports()
        .unwrap_or_default()
        .iter()
        .map(|i| json!({"library":i.dylib,"name":i.name}))
        .collect();
    let arch = format!("cputype 0x{:X}", m.header.cputype);
    finish(
        "Mach-O",
        bytes,
        arch,
        Some(m.entry),
        &sections,
        imports,
        json!({}),
    )
}

/// Universal (fat) Mach-O: list every slice, then triage the first slice that parses.
/// Offsets in the triage are relative to that slice, which is stated in `analysed_slice`.
fn fat_summary(bytes: &[u8], multi: &goblin::mach::MultiArch<'_>) -> Value {
    let arches = multi.arches().unwrap_or_default();
    let slices: Vec<Value> = arches
        .iter()
        .map(|a| {
            json!({"cputype": format!("0x{:X}", a.cputype),
                "file_offset": format!("0x{:X}", a.offset), "size": a.size})
        })
        .collect();
    let analysed = arches.iter().find_map(|a| {
        let slice = a.slice(bytes);
        match Object::parse(slice) {
            Ok(Object::Mach(Mach::Binary(m))) => Some((a.cputype, mach_summary(slice, &m))),
            _ => None,
        }
    });
    let mut out = json!({
        "format": "Mach-O",
        "universal": true,
        "size_bytes": bytes.len(),
        "entropy": round3(entropy(bytes)),
        "slices": slices,
        "analysed_slice": Value::Null,
    });
    if let Some((cputype, inner)) = analysed {
        if let (Some(o), Some(i)) = (out.as_object_mut(), inner.as_object()) {
            for (k, v) in i {
                if !["format", "size_bytes", "entropy", "limitations"].contains(&k.as_str()) {
                    o.insert(k.clone(), v.clone());
                }
            }
        }
        out["analysed_slice"] = json!(format!("0x{cputype:X}"));
    }
    out
}

/// Format-agnostic summary. Never fails: unsupported or malformed input is reported as such.
pub fn summary(bytes: &[u8]) -> Value {
    let base = |format: &str, error: Option<String>| {
        json!({
            "format": format,
            "size_bytes": bytes.len(),
            "entropy": round3(entropy(bytes)),
            "magic_hex": hex::encode(&bytes[..bytes.len().min(4)]),
            "error": error,
            "limitations": ["Format not recognised as PE, ELF or Mach-O; no structural triage performed"],
        })
    };
    match Object::parse(bytes) {
        Ok(Object::PE(pe)) => pe_summary(bytes, &pe),
        Ok(Object::Elf(elf)) => elf_summary(bytes, &elf),
        Ok(Object::Mach(Mach::Binary(m))) => mach_summary(bytes, &m),
        Ok(Object::Mach(Mach::Fat(multi))) => fat_summary(bytes, &multi),
        Ok(Object::Archive(_)) => base("archive", None),
        Ok(_) => base("unknown", None),
        Err(e) => {
            // Only report "invalid" when the magic really claims a supported format.
            let claims_format = bytes.starts_with(b"MZ")
                || bytes.starts_with(b"\x7fELF")
                || matches!(
                    bytes.get(..4),
                    Some(
                        [0xFE, 0xED, 0xFA, 0xCE | 0xCF]
                            | [0xCE | 0xCF, 0xFA, 0xED, 0xFE]
                            | [0xCA, 0xFE, 0xBA, 0xBE]
                    )
                );
            if claims_format {
                base("invalid", Some(e.to_string()))
            } else {
                base("unknown", None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[7u8; 100]), 0.0);
        let all: Vec<u8> = (0..=255u8).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn unknown_bytes_are_reported_not_fabricated() {
        let v = summary(b"plain text, not an executable");
        assert_eq!(v["format"], "unknown");
        assert!(v["sections"].is_null());
    }

    #[test]
    fn truncated_elf_is_reported_as_invalid() {
        let v = summary(b"\x7fELF\x02\x01");
        assert_eq!(v["format"], "invalid");
        assert!(v["error"].is_string());
    }

    #[test]
    fn imphash_uses_library_stem_and_lowercase_names() {
        let a = imphash(&[("KERNEL32.dll".into(), "CreateFileA".into())]);
        let b = format!("{:x}", Md5::digest(b"kernel32.createfilea"));
        assert_eq!(a, b);
    }
}
