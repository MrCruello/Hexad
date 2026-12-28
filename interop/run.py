#!/usr/bin/env python3
"""Checks the Java engine (JAR, Windows, Android) and the Rust engine (HTML) against each other and against gpg.

Usage: interop/run.py [WORD...]   only runs groups whose name contains a WORD
(needs dist/hexad.jar and web/engine/target/debug/hexad-rs)
"""
import concurrent.futures, os, pathlib, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENGINES = {
    "java": ["java", "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1", "-Xshare:auto", "-jar", str(ROOT / "dist/hexad.jar")],
    "rust": [str(ROOT / "web/engine/target/debug/hexad-rs")],
}
PROFILES = ["mldsa65", "mldsa87", "slhdsa128s", "slhdsa128f", "slhdsa256s", "curve25519"]
TEXT = "Grüße, 世界\n- dash line\nFrom here  \n\nend"
BODY = os.urandom(300_000)


class Side:
    def __init__(self, engine, base):
        self.engine, self.home = engine, base / engine
        self.home.mkdir(parents=True)
        self.dir = base

    def __call__(self, *args, code=0, key="pass", pw=None):
        cmd = ENGINES[self.engine] + [*map(str, args), "--home", str(self.home)]
        for opt, v in (("--passphrase-file", key), ("--password-file", pw)):
            if v is not None:
                f = self.dir / f"secret-{v}"
                f.write_text(v)
                cmd += [opt, str(f)]
        r = subprocess.run(cmd, capture_output=True, timeout=120)
        if r.returncode != code:
            raise AssertionError(f"{self.engine} {args[0]}: exit {r.returncode}, wanted {code}\n"
                                 + r.stderr.decode()[-600:] + r.stdout.decode(errors="replace")[-300:])
        return r.stdout


def same(a, b, what):
    if a != b:
        raise AssertionError(f"{what}: content differs ({len(a)} and {len(b)} bytes)")


def exchange(a, b, fa, d, tag):
    """a holds the secret key fa, b only its public key."""
    body, text = d / "body", d / "text"
    body.write_bytes(BODY)
    text.write_text(TEXT)
    n = 0
    for binary in ([], ["--binary"]):
        m = d / f"{tag}{len(binary)}"
        b("encrypt", body, "--to", fa, "--out", m, *binary)
        same(a("decrypt", m), BODY, "decrypt") if a.engine == "java" else (
            a("decrypt", m, "--out", d / "o"), same((d / "o").read_bytes(), BODY, "decrypt"))
        s = d / f"{tag}{len(binary)}.sig"
        a("sign", body, "--sign", fa, "--out", s, *binary)
        b("verify", s, body)
        b("verify", s, text, code=1)
        n += 4
    both = d / f"{tag}.both"
    a("encrypt", body, "--to", fa, "--sign", fa, "--out", both)
    a("decrypt", both, "--out", d / "o2")
    only = d / f"{tag}.signed"
    a("encrypt", body, "--sign", fa, "--out", only)
    b("decrypt", only, "--out", d / "o3")
    same((d / "o3").read_bytes(), BODY, "signed")
    mixed = d / f"{tag}.mixed"
    a("encrypt", body, "--to", fa, "--sign", fa, "--out", mixed, pw="word")
    b("decrypt", mixed, "--out", d / "o4", pw="word")
    same((d / "o4").read_bytes(), BODY, "password")
    b("decrypt", mixed, "--out", d / "o5", code=2, pw="wrong")
    c = d / f"{tag}.clear"
    a("clearsign", text, "--sign", fa, "--out", c)
    b("verify", c)
    bad = d / f"{tag}.clearbad"
    bad.write_text(c.read_text().replace("here", "there"))
    b("verify", bad, code=1)
    return n + 8


def profile(p, maker, d):
    other = "rust" if maker == "java" else "java"
    a, b = Side(maker, d), Side(other, d)
    fpr = a("generate", p, f"Test {p} <t@example.org>").decode().split()[-1]
    a("export", fpr, "--out", d / "pub")
    same(b("import", d / "pub").decode().split(), [fpr], "fingerprint")
    n = exchange(a, b, fpr, d, "x")
    # The other engine must also accept, unlock and use the same secret key.
    a("export-secret", fpr, "--out", d / "sec")
    b("import", d / "sec")
    b("sign", d / "body", "--sign", fpr, "--out", d / "s2")
    a("verify", d / "s2", d / "body")
    b("sign", d / "body", "--sign", fpr, "--out", d / "s3", code=2, key="wrong")
    b("decrypt", d / "x.both", "--out", d / "o6")
    same((d / "o6").read_bytes(), BODY, "shared secret key")
    # A passphrase changed by one engine must work in the other.
    (d / "secret-new").write_text("new")
    b("passphrase", fpr, "--new-passphrase-file", d / "secret-new")
    b("export-secret", fpr, "--out", d / "sec2")
    c = Side(maker, d / "again")
    c("import", d / "sec2")
    c("sign", d / "body", "--sign", fpr, "--out", d / "s4", key="new")
    return n + 9


def gpg_case(engine, algo, d):
    e = Side(engine, d)
    gh = pathlib.Path(tempfile.mkdtemp(prefix="hxg"))  # short path: the agent socket name is limited
    gh.chmod(0o700)

    def gpg(*args, code=0):
        r = subprocess.run(["gpg", "--homedir", str(gh), "--batch", "--yes", "--pinentry-mode", "loopback",
                            "--passphrase", "pass", "--trust-model", "always", *map(str, args)], capture_output=True)
        if (r.returncode != 0) != (code != 0):
            raise AssertionError(f"gpg {args}: exit {r.returncode}\n{r.stderr.decode()[-500:]}")
        return r.stdout

    try:
        gpg("--quick-gen-key", f"Old {algo} <old@example.org>", algo, "default" if algo == "future-default" else "sign,cert", "never")
        fpr = [l.split(":")[9] for l in gpg("--with-colons", "-k").decode().splitlines() if l.startswith("fpr")][0]
        if algo != "future-default":
            gpg("--quick-add-key", fpr, algo, "encr", "never")
        (d / "sec").write_bytes(gpg("--armor", "--export-secret-keys", fpr))
        same(e("import", d / "sec").decode().split(), [fpr], "fingerprint")
        body, text = d / "body", d / "text"
        body.write_bytes(BODY)
        text.write_text(TEXT)
        gpg("-o", d / "g1", "-r", fpr, "--sign", "-u", fpr, "--encrypt", body)
        e("decrypt", d / "g1", "--out", d / "o1")
        same((d / "o1").read_bytes(), BODY, "from gpg")
        e("encrypt", body, "--to", fpr, "--sign", fpr, "--out", d / "e1")
        same(gpg("--decrypt", d / "e1"), BODY, "to gpg")
        gpg("-o", d / "g2", "--symmetric", body)
        e("decrypt", d / "g2", "--out", d / "o2", pw="pass")
        same((d / "o2").read_bytes(), BODY, "password from gpg")
        gpg("-o", d / "g3", "--detach-sign", body)
        e("verify", d / "g3", body)
        e("sign", body, "--sign", fpr, "--out", d / "e3")
        gpg("--verify", d / "e3", body)
        gpg("--verify", d / "e3", text, code=1)
        gpg("-o", d / "g4", "--clearsign", text)
        e("verify", d / "g4")
        e("clearsign", text, "--sign", fpr, "--out", d / "e4")
        gpg("--verify", d / "e4")
        return 11
    finally:
        subprocess.run(["gpgconf", "--homedir", str(gh), "--kill", "gpg-agent"], capture_output=True)
        shutil.rmtree(gh, ignore_errors=True)


def main():
    base = pathlib.Path(tempfile.mkdtemp(prefix="hexad-interop-"))
    jobs = {}
    wanted = lambda name: len(sys.argv) < 2 or any(w in name for w in sys.argv[1:])
    with concurrent.futures.ThreadPoolExecutor(int(os.environ.get('JOBS', 4))) as ex:
        for p in PROFILES:
            for maker in ENGINES:
                if not wanted(f"{p}, made by {maker}"):
                    continue
                d = base / f"{p}-{maker}"
                d.mkdir()
                jobs[ex.submit(profile, p, maker, d)] = f"{p}, made by {maker}"
        for engine in ENGINES:
            for algo in ("rsa3072", "future-default"):
                if not wanted(f"{engine} with gpg, {algo}"):
                    continue
                d = base / f"gpg-{engine}-{algo}"
                d.mkdir()
                jobs[ex.submit(gpg_case, engine, algo, d)] = f"{engine} with gpg, {algo}"
        bad = 0
        for f in concurrent.futures.as_completed(jobs):
            try:
                print(f"ok    {jobs[f]}: {f.result()} checks", flush=True)
            except Exception as e:
                bad += 1
                print(f"FAIL  {jobs[f]}: {e}", flush=True)
    shutil.rmtree(base)
    print("all passed" if not bad else f"{bad} failed")
    return bad != 0


if __name__ == "__main__":
    sys.exit(main())
