//! Deterministic robustness tests: every parser entry point must return (Ok or Err) on hostile
//! input and never panic. Inputs are mutated seeds driven by a fixed-seed PRNG, so failures reproduce.
//! This is not coverage-guided fuzzing; it is a fast regression net that runs in CI.
use crate::{capabilities, decode, flow, intelligence, reverse, triage};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

/// Synthetic x64 PE with one executable section, the same shape used by the unit fixtures.
fn pe_seed() -> Vec<u8> {
    fn put_u16(b: &mut [u8], i: usize, v: u16) {
        b[i..i + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(b: &mut [u8], i: usize, v: u32) {
        b[i..i + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(b: &mut [u8], i: usize, v: u64) {
        b[i..i + 8].copy_from_slice(&v.to_le_bytes());
    }
    let mut b = vec![0u8; 0x400];
    b[0..2].copy_from_slice(b"MZ");
    put_u32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    put_u16(&mut b, 0x84, 0x8664);
    put_u16(&mut b, 0x86, 1);
    put_u16(&mut b, 0x94, 0xF0);
    put_u16(&mut b, 0x96, 0x22);
    let opt = 0x98;
    put_u16(&mut b, opt, 0x20b);
    put_u32(&mut b, opt + 0x10, 0x1000);
    put_u32(&mut b, opt + 0x14, 0x1000);
    put_u64(&mut b, opt + 0x18, 0x140000000);
    put_u32(&mut b, opt + 0x20, 0x1000);
    put_u32(&mut b, opt + 0x24, 0x200);
    put_u32(&mut b, opt + 0x38, 0x2000);
    put_u32(&mut b, opt + 0x3c, 0x200);
    put_u16(&mut b, opt + 0x44, 3);
    put_u32(&mut b, opt + 0x6c, 16);
    let sec = 0x188;
    b[sec..sec + 5].copy_from_slice(b".text");
    put_u32(&mut b, sec + 8, 0x200);
    put_u32(&mut b, sec + 12, 0x1000);
    put_u32(&mut b, sec + 16, 0x200);
    put_u32(&mut b, sec + 20, 0x200);
    put_u32(&mut b, sec + 36, 0x60000020);
    b[0x200..0x400].fill(0x90);
    b[0x200..0x20A].copy_from_slice(&[0xB8, 0x14, 0, 0, 0, 0xE8, 0x05, 0, 0, 0]);
    b[0x20F] = 0xC3;
    b
}

fn mutate(seed: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = seed.to_vec();
    match rng.below(5) {
        0 => {
            for _ in 0..1 + rng.below(8) {
                let i = rng.below(out.len());
                if let Some(byte) = out.get_mut(i) {
                    *byte ^= 1 << rng.below(8);
                }
            }
        }
        1 => {
            for _ in 0..1 + rng.below(16) {
                let i = rng.below(out.len());
                if let Some(byte) = out.get_mut(i) {
                    *byte = rng.next() as u8;
                }
            }
        }
        2 => {
            let len = rng.below(out.len() + 1);
            out.truncate(len);
        }
        3 => {
            if out.len() >= 4 {
                let i = rng.below(out.len() - 3);
                let extremes = [
                    0u32,
                    1,
                    0x7FFF_FFFF,
                    0x8000_0000,
                    0xFFFF_FFFF,
                    0x400,
                    0x1000,
                ];
                let v = extremes[rng.below(extremes.len())];
                out[i..i + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        _ => {
            let at = rng.below(out.len() + 1);
            let extra: Vec<u8> = (0..rng.below(64)).map(|_| rng.next() as u8).collect();
            out.splice(at..at, extra);
        }
    }
    out
}

/// Every entry point that accepts an arbitrary file. Results are discarded; only panics matter.
fn exercise_all(bytes: &[u8]) {
    let _ = triage::summary(bytes);
    let _ = intelligence::extract_text(bytes);
    let _ = intelligence::inventory(bytes, false);
    let _ = intelligence::worksheet(bytes, None, false, &intelligence::TaskParams::default());
    let _ = decode::scan(bytes, 30, false);
    let _ = reverse::compiler(bytes);
    let _ = reverse::disasm(bytes, None, 64);
    let _ = reverse::function_candidates(bytes, 32);
    let _ = reverse::xrefs(bytes, None, Some("ExitProcess"), 16);
    let _ = reverse::xrefs(bytes, Some(0x1000), None, 16);
    let _ = reverse::constants(bytes, Some(0x14), None, 16);
    let _ = reverse::constants(bytes, None, Some("xor"), 16);
    let _ = flow::trace(bytes, None, 400, 40);
    let _ = capabilities::classify(bytes, 8);
    let _ = intelligence::xor_crib(bytes, "https://example.com", 4, 5, false);
}

#[test]
fn every_truncation_of_a_pe_is_handled() {
    let seed = pe_seed();
    for len in 0..=seed.len() {
        exercise_all(&seed[..len]);
    }
}

#[test]
fn mutated_pe_inputs_never_panic() {
    let seed = pe_seed();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..400 {
        let input = mutate(&seed, &mut rng);
        exercise_all(&input);
    }
}

#[test]
fn mutated_system_elf_never_panics() {
    // Skipped where no system ELF exists.
    let Ok(system) = std::fs::read("/bin/ls") else {
        return;
    };
    let seed = &system[..system.len().min(16 * 1024)];
    let mut rng = Rng(0x0123_4567_89AB_CDEF);
    for _ in 0..60 {
        let input = mutate(seed, &mut rng);
        exercise_all(&input);
    }
}

#[test]
fn random_noise_never_panics() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    for _ in 0..200 {
        let len = rng.below(2048);
        let noise: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        exercise_all(&noise);
    }
}
