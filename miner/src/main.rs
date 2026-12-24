mod keccak;
mod search;

use search::{search, Engine};
use std::time::Duration;

const USAGE: &str = "selmine: find a function name with a given 4-byte selector

  selmine mine --target 'deposit(uint256)' --prefix enter[,add,...]
  selmine mine --selector 0xb6b55f25 --types '(uint256)' --prefix enter[,add,...]
  selmine selector 'deposit(uint256)'
  selmine bench

mine options:
  --types T      argument types of the new name (default: those of --target)
  --engine E     auto, avx2 or scalar (default auto)
  --timeout S    give up after S seconds
bench options:
  --seconds S    length of each run (default 3)
  --runs N       runs per engine (default 3)
both:
  --threads N    worker threads (default: half of the logical cores)";

fn main() {
    if let Err(message) = run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("{message}");
        std::process::exit(1);
    }
}

fn run(args: &[String]) -> Result<(), String> {
    match args.split_first() {
        Some((command, rest)) if command == "mine" => mine(&Options::parse(
            rest,
            &[
                "--target",
                "--selector",
                "--types",
                "--prefix",
                "--engine",
                "--timeout",
                "--threads",
            ],
        )?),
        Some((command, rest)) if command == "bench" => bench(&Options::parse(
            rest,
            &["--seconds", "--runs", "--threads"],
        )?),
        Some((command, [signature])) if command == "selector" => {
            println!("0x{:08x}", keccak::selector(signature));
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

/// `--name value` pairs.
struct Options<'a>(Vec<(&'a str, &'a str)>);

impl<'a> Options<'a> {
    fn parse(args: &'a [String], allowed: &[&str]) -> Result<Self, String> {
        let mut pairs = Vec::new();
        for pair in args.chunks(2) {
            match pair {
                [name, value] if allowed.contains(&name.as_str()) => {
                    pairs.push((name.as_str(), value.as_str()))
                }
                _ => return Err(format!("bad option: {}\n\n{USAGE}", pair[0])),
            }
        }
        Ok(Options(pairs))
    }

    fn get(&self, name: &str) -> Option<&'a str> {
        self.0.iter().find(|pair| pair.0 == name).map(|pair| pair.1)
    }

    fn number(&self, name: &str) -> Result<Option<u64>, String> {
        self.get(name)
            .map(|text| {
                text.parse()
                    .map_err(|_| format!("{name} needs a whole number"))
            })
            .transpose()
    }

    fn threads(&self) -> Result<usize, String> {
        let cores = std::thread::available_parallelism().map_or(2, |count| count.get());
        Ok(self
            .number("--threads")?
            .map_or(cores / 2, |count| count as usize)
            .max(1))
    }
}

fn mine(options: &Options) -> Result<(), String> {
    let target = options.get("--target");
    let want = match (target, options.get("--selector")) {
        (Some(signature), None) => keccak::selector(signature),
        (None, Some(hex)) => {
            let digits = hex.trim_start_matches("0x");
            u32::from_str_radix(digits, 16)
                .ok()
                .filter(|_| digits.len() == 8)
                .ok_or("--selector needs 8 hex digits")?
        }
        _ => return Err("give either --target or --selector".into()),
    };
    let types = options
        .get("--types")
        .or_else(|| target.and_then(|signature| signature.find('(').map(|at| &signature[at..])))
        .filter(|types| types.starts_with('(') && types.ends_with(')'))
        .ok_or("argument types missing, for example --types '(uint256)'")?;
    let prefixes: Vec<String> = options
        .get("--prefix")
        .ok_or("--prefix missing")?
        .split(',')
        .map(String::from)
        .collect();
    if !prefixes.iter().all(|prefix| is_identifier(prefix)) {
        return Err("every prefix must be a valid Solidity identifier".into());
    }
    let engine = match options.get("--engine").unwrap_or("auto") {
        "auto" => Engine::detect(),
        "scalar" => Engine::Scalar,
        "avx2" if Engine::detect() == Engine::Avx2 => Engine::Avx2,
        "avx2" => return Err("this CPU has no AVX2".into()),
        other => return Err(format!("unknown engine {other}")),
    };
    let limit = options.number("--timeout")?.map(Duration::from_secs);

    let outcome = search(&prefixes, types, want, engine, options.threads()?, limit);
    let seconds = outcome.elapsed.as_secs_f64();
    eprintln!(
        "{:.2e} hashes in {seconds:.1} s, {:.1} MH/s, {engine:?}",
        outcome.hashes as f64,
        outcome.hashes as f64 / seconds / 1e6
    );
    let signature = outcome.signature.ok_or("no match found")?;
    assert_eq!(
        keccak::selector(&signature),
        want,
        "search returned a wrong name"
    );
    println!("0x{want:08x} {signature}");
    Ok(())
}

fn is_identifier(text: &str) -> bool {
    let valid = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
    text.chars().all(valid) && text.starts_with(|c: char| !c.is_ascii_digit())
}

fn bench(options: &Options) -> Result<(), String> {
    let threads = options.threads()?;
    let limit = Some(Duration::from_secs(
        options.number("--seconds")?.unwrap_or(3),
    ));
    println!("{}, {threads} threads", cpu_name());
    let engines: &[Engine] = match Engine::detect() {
        Engine::Avx2 => &[Engine::Scalar, Engine::Avx2],
        Engine::Scalar => &[Engine::Scalar],
    };
    for engine in engines {
        for _ in 0..options.number("--runs")?.unwrap_or(3) {
            // A match only ends a run early. The rate is still valid.
            let outcome = search(&["bench".into()], "(uint256)", 0, *engine, threads, limit);
            let rate = outcome.hashes as f64 / outcome.elapsed.as_secs_f64();
            let name = format!("{engine:?}").to_lowercase();
            println!(
                "{name:<6} {:>7.1} MH/s   average time per name {:>6.0} s",
                rate / 1e6,
                (1u64 << 32) as f64 / rate
            );
        }
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
#[allow(unused_unsafe)] // `__cpuid` is safe on recent toolchains and unsafe on older ones.
fn cpu_name() -> String {
    use std::arch::x86_64::__cpuid;
    if unsafe { __cpuid(0x8000_0000) }.eax < 0x8000_0004 {
        return "unknown CPU".into();
    }
    let mut bytes = Vec::new();
    for leaf in 0x8000_0002u32..=0x8000_0004 {
        let part = unsafe { __cpuid(leaf) };
        for register in [part.eax, part.ebx, part.ecx, part.edx] {
            bytes.extend(register.to_le_bytes());
        }
    }
    String::from_utf8_lossy(&bytes)
        .trim_matches(['\0', ' '])
        .to_string()
}

#[cfg(not(target_arch = "x86_64"))]
fn cpu_name() -> String {
    std::env::consts::ARCH.into()
}
