//! Test-only command line for the browser engine. It takes the same commands as `java -jar hexad.jar`, so the
//! two implementations can be checked against each other.

use std::{fs, path::Path, process::ExitCode};

use hexad_engine::{
    error::{Fail, Kind, Res, fail},
    keys::Keyring,
    message::SignatureResult,
    structure::KeyStructure,
};

fn io(e: std::io::Error) -> Fail {
    Fail { kind: Kind::InvalidInput, message: e.to_string() }
}

fn load(home: &Path) -> Res<Keyring> {
    let mut r = Keyring::default();
    fs::create_dir_all(home).map_err(io)?;
    for e in fs::read_dir(home).map_err(io)? {
        let p = e.map_err(io)?.path();
        if p.extension().is_some_and(|x| x == "pgp") {
            r.restore(&fs::read(&p).map_err(io)?, false)?;
        }
    }
    for f in fs::read_to_string(home.join("verified.txt")).unwrap_or_default().split_whitespace() {
        r.verified.insert(f.to_string());
    }
    Ok(r)
}

fn save(home: &Path, r: &Keyring) -> Res<()> {
    for k in &r.keys {
        fs::write(home.join(format!("{}.pgp", k.fingerprint())), k.to_bytes()?).map_err(io)?;
    }
    fs::write(home.join("verified.txt"), r.verified.iter().map(|f| format!("{f}\n")).collect::<String>()).map_err(io)
}

fn report(sigs: &[SignatureResult]) -> bool {
    for s in sigs {
        println!("signature: {}", serde_json::to_string(s).unwrap());
    }
    !sigs.is_empty()
        && sigs.iter().all(|s| {
            use hexad_engine::policy::SigStatus::*;
            matches!(s.status, ValidVerified | ValidUnverified)
        })
}

/// The start of that day in UTC as seconds; `None` for never.
fn date(s: &str) -> Res<Option<u64>> {
    if s == "never" || s.is_empty() {
        return Ok(None);
    }
    let n: Vec<i64> = s.split('-').filter_map(|x| x.parse().ok()).collect();
    let [y, m, d] = n[..] else { return fail(Kind::InvalidInput, "Write the date as YYYY-MM-DD, or never.") };
    // Days since 1970, counting years from March.
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    Ok(Some(((y * 365 + y / 4 - y / 100 + y / 400 + (m * 153 + 2) / 5 + d - 1 - 719_468) * 86_400) as u64))
}

fn day(t: u64) -> String {
    let z = t as i64 / 86_400 + 719_468;
    let e = z / 146_097;
    let r = z % 146_097;
    let y = (r - r / 1460 + r / 36_524 - r / 146_096) / 365;
    let n = r - (365 * y + y / 4 - y / 100);
    let m = (5 * n + 2) / 153;
    let (d, m) = (n - (153 * m + 2) / 5 + 1, if m < 10 { m + 3 } else { m - 9 });
    format!("{:04}-{m:02}-{d:02}", y + e * 400 + i64::from(m <= 2))
}

/// The same text as `KeyStructure.describe` in Java.
fn describe(k: &KeyStructure) -> String {
    use std::fmt::Write;
    let pretty = |f: &str| f.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(" ");
    let list = |l: &[String]| if l.is_empty() { "none listed".to_string() } else { l.join(", ") };
    let mut b = String::new();
    let own = if k.secret { ", your own key" } else { "" };
    let ver = if k.verified { "verified" } else { "not verified" };
    writeln!(b, "{}\nVersion {}, {}, {ver} by you{own}", pretty(&k.fingerprint), k.version, k.status.to_lowercase()).unwrap();
    for n in &k.names {
        let status = if n.status == "VALID" { String::new() } else { format!(" ({})", n.status.to_lowercase()) };
        writeln!(b, "Name: {}{}{status}", n.text, if n.main { " (main)" } else { "" }).unwrap();
        for c in &n.certifications {
            let private = if c.exportable { "" } else { ", private" };
            writeln!(b, "  certified by {} [{}] on {}{private}", c.name, &c.by[..16], day(c.made)).unwrap();
        }
    }
    for (i, x) in k.parts.iter().enumerate() {
        writeln!(b, "{}{}", if i == 0 { "Primary key" } else { "Subkey" }, if x.used { " *" } else { "" }).unwrap();
        writeln!(b, "  {}", pretty(&x.fingerprint)).unwrap();
        let pq = if x.post_quantum { "post-quantum" } else { "classical" };
        writeln!(b, "  {}, {}, {pq}, version {}", x.algorithm, x.size, x.version).unwrap();
        let end = x.expires.map_or("never expires".to_string(), |e| format!("expires {}", day(e)));
        writeln!(b, "  Created {}, {end}, {}", day(x.created), x.status.to_lowercase()).unwrap();
        writeln!(b, "  Purpose: {}. {}\n  {}", x.purpose(), x.reason, x.check).unwrap();
    }
    let v2 = if k.seipd_v2 { "" } else { " (SEIPD v2 not supported)" };
    writeln!(b, "Accepts ciphers: {}\nAccepts AEAD: {}{v2}", list(&k.ciphers), list(&k.modes)).unwrap();
    writeln!(b, "Accepts hashes: {}", list(&k.hashes)).unwrap();
    writeln!(b, "Messages: {}", k.encryption.as_deref().unwrap_or("cannot be encrypted to this key")).unwrap();
    k.problems.iter().for_each(|p| writeln!(b, "! {p}").unwrap());
    k.notes.iter().for_each(|p| writeln!(b, "- {p}").unwrap());
    b
}

fn run() -> Res<bool> {
    let mut args = std::env::args().skip(1).peekable();
    let (mut home, mut pass, mut new_pass, mut password, mut sign, mut out, mut to, mut binary) =
        (String::from("."), String::new(), String::new(), String::new(), None, None, Vec::new(), false);
    let (mut expires, mut reason, mut replaces, mut subkey, mut name) = (None, String::new(), None, None, None);
    let (mut compromised, mut main, mut public, mut withdraw) = (false, false, false, false);
    let mut pos = Vec::new();
    while let Some(a) = args.next() {
        let mut value = || args.next().unwrap_or_default();
        match a.as_str() {
            "--home" => home = value(),
            "--passphrase-file" => pass = fs::read_to_string(value()).map_err(io)?.trim_end().into(),
            "--new-passphrase-file" => new_pass = fs::read_to_string(value()).map_err(io)?.trim_end().into(),
            "--password-file" => password = fs::read_to_string(value()).map_err(io)?.trim_end().into(),
            "--sign" => sign = Some(value()),
            "--to" => to.push(value()),
            "--out" => out = Some(value()),
            "--binary" => binary = true,
            "--expires" => expires = date(&value())?,
            "--reason" => reason = value(),
            "--replaces" => replaces = Some(value()),
            "--subkey" => subkey = Some(value()),
            "--name" => name = Some(value()),
            "--compromised" => compromised = true,
            "--main" => main = true,
            "--public" => public = true,
            "--withdraw" => withdraw = true,
            _ => pos.push(a),
        }
    }
    let home = Path::new(&home);
    let mut r = load(home)?;
    let read = |i: usize| fs::read(pos.get(i).map(String::as_str).unwrap_or("")).map_err(io);
    let write = |d: &[u8]| match &out {
        Some(p) => fs::write(p, d).map_err(io),
        None => std::io::Write::write_all(&mut std::io::stdout(), d).map_err(io),
    };
    let arg = |i: usize| pos.get(i).cloned().unwrap_or_default();
    match arg(0).as_str() {
        "generate" => {
            println!("{}", r.generate(&arg(1), &arg(2), &pass, expires)?.fingerprint);
            save(home, &r)?;
        }
        "passphrase" => {
            r.change_passphrase(&arg(1), &pass, &new_pass)?;
            save(home, &r)?;
        }
        "inspect-key" => {
            let found = if Path::new(&arg(1)).is_file() { r.inspect_data(&read(1)?)? } else { vec![r.inspect_key(&arg(1))?] };
            write(found.iter().map(describe).collect::<Vec<_>>().join("\n").as_bytes())?;
        }
        "revocation-certificate" => write(r.revocation_certificate(&arg(1), &pass)?.as_bytes())?,
        c @ ("add-name" | "revoke-name" | "add-subkey" | "revoke-subkey" | "expiry" | "revoke" | "certify") => {
            let (k, x, me) = (arg(1), arg(2), sign.unwrap_or_default());
            match c {
                "add-name" => r.add_name(&k, &pass, &x, main)?,
                "revoke-name" => r.revoke_name(&k, &pass, &x)?,
                "add-subkey" => r.add_subkey(&k, &pass, &x, expires, replaces.as_deref())?,
                "revoke-subkey" => r.revoke_subkey(&k, &pass, &x, compromised, &reason)?,
                "expiry" => match subkey {
                    Some(s) => r.set_subkey_expiry(&k, &pass, &s, date(&x)?)?,
                    None => r.set_expiry(&k, &pass, date(&x)?)?,
                },
                "revoke" => r.revoke(&k, &pass, compromised, &reason)?,
                _ if withdraw => r.withdraw(&k, &me, &pass)?,
                _ => r.certify(&k, name.as_deref(), &me, &pass, public)?,
            };
            if c == "add-subkey" {
                println!("{}", r.inspect_key(&k)?.parts.last().unwrap().fingerprint);
            }
            save(home, &r)?;
        }
        "import" => {
            for k in r.import(&read(1)?)? {
                println!("{}", k.fingerprint);
            }
            save(home, &r)?;
        }
        "list" => println!("{}", serde_json::to_string_pretty(&r.list()).unwrap()),
        "export" => write(r.export_public(&arg(1))?.as_bytes())?,
        "export-secret" => write(r.export_secret(&arg(1))?.as_bytes())?,
        "encrypt" => write(&r.encrypt(read(1)?, &to, &password, sign.as_deref(), &pass, !binary)?)?,
        "decrypt" => {
            let (d, i) = r.decrypt(&read(1)?, &pass, &password)?;
            write(&d)?;
            eprintln!("{}", serde_json::to_string(&i).unwrap());
            return Ok(i.signatures.is_empty() || report(&i.signatures));
        }
        "sign" => write(&r.sign_detached(&read(1)?, sign.as_deref().unwrap_or(""), &pass, !binary)?)?,
        "clearsign" => {
            let t = String::from_utf8_lossy(&read(1)?).into_owned();
            write(r.sign_cleartext(&t, sign.as_deref().unwrap_or(""), &pass)?.as_bytes())?;
        }
        "verify" if pos.len() > 2 => return Ok(report(&r.verify_detached(&read(2)?, &read(1)?)?)),
        "verify" => {
            let (t, s) = r.verify_cleartext(&String::from_utf8_lossy(&read(1)?))?;
            write(t.as_bytes())?;
            return Ok(report(&s));
        }
        c => return fail(Kind::InvalidInput, format!("Unknown command: {c}")),
    }
    Ok(true)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("{:?}: {}", e.kind, e.message);
            ExitCode::from(2)
        }
    }
}
