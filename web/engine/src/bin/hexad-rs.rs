//! Test-only command line for the browser engine. It takes the same commands as `java -jar hexad.jar`, so the
//! two implementations can be checked against each other.

use std::{fs, path::Path, process::ExitCode};

use hexad_engine::{
    error::{Fail, Kind, Res, fail},
    keys::Keyring,
    message::SignatureResult,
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
            r.import(&fs::read(&p).map_err(io)?)?;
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

fn run() -> Res<bool> {
    let mut args = std::env::args().skip(1).peekable();
    let (mut home, mut pass, mut new_pass, mut password, mut sign, mut out, mut to, mut binary) =
        (String::from("."), String::new(), String::new(), String::new(), None, None, Vec::new(), false);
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
            println!("{}", r.generate(&arg(1), &arg(2), &pass, None)?.fingerprint);
            save(home, &r)?;
        }
        "passphrase" => {
            r.change_passphrase(&arg(1), &pass, &new_pass)?;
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
