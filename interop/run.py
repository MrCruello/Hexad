#!/usr/bin/env python3
"""Checks the Java engine (JAR, Windows, Android) and the Rust engine (HTML) against each other and against gpg.

Usage: interop/run.py [WORD...]   only runs groups whose name contains a WORD
(needs dist/hexad.jar and web/engine/target/debug/hexad-rs)
"""
import concurrent.futures, os, pathlib, re, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENGINES = {
    "java": ["java", "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1", "-Xshare:auto", "-jar", str(ROOT / "dist/hexad.jar")],
    "rust": [str(ROOT / "web/engine/target/debug/hexad-rs")],
}
PROFILES = ["max", "mldsa87", "slhdsa256s", "mldsa65", "slhdsa128s", "slhdsa128f", "v4-mlkem768", "v4-p521",
            "v4-p384"]
# Keys made by Hexad 1.1.0 of types that are no longer created.
OLD = ["curve448", "curve25519", "v4-mlkem768", "v4"]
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


def described(sides, f):
    """Every engine must say exactly the same about the keys in a file."""
    # Whose key it is and whether it was verified differs between the two; what the key is does not.
    texts = [re.sub(r"(?m)^(Version .*), (not )?verified by you(, your own key)?$", r"\1", s("inspect-key", f).decode()) for s in sides]
    if texts[0] != texts[1]:
        import difflib
        raise AssertionError("descriptions differ\n" + "\n".join(difflib.unified_diff(*[t.split("\n") for t in texts])))
    return texts[0]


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


def made(side, p, name, *args):
    """A new key, or one of the saved old ones for "old TYPE"."""
    if not p.startswith("old "):
        return side("generate", p, name, *args).decode().split()[-1]
    fpr = side("import", ROOT / f"interop/vectors/deprecated/hexad-{p[4:]}.asc").decode().split()[-1]
    (side.dir / "secret-pass").write_text("pass")
    side("passphrase", fpr, "--new-passphrase-file", side.dir / "secret-pass", key="correct horse")
    side("add-name", fpr, name, "--main")
    side("revoke-name", fpr, f"Old {p[4:]}")
    if args:
        side("expiry", fpr, args[1])
    return fpr


def refused(engine, _, d):
    """No command creates what the agencies advise against."""
    e = Side(engine, d)
    for t in ("curve25519", "curve448", "v4"):
        e("generate", t, "A", code=2)
    for p in ("mldsa65", "v4-p384"):
        fpr = e("generate", p, "A").decode().split()[-1]
        for t in ("x25519", "x448", "ed25519", "ed448"):
            e("add-subkey", fpr, t, code=2)
        if p == "mldsa65":
            e("add-subkey", fpr, "p521-sign", code=2)
    return 12


def profile(p, maker, d):
    other = "rust" if maker == "java" else "java"
    a, b = Side(maker, d), Side(other, d)
    fpr = made(a, p, f"Test {p} <t@example.org>")
    a("export", fpr, "--out", d / "pub")
    if ("Deprecated: " in described([a, b], d / "pub")) != p.startswith("old "):
        raise AssertionError("wrong deprecation")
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
    described([a, b], d / "sec2")
    return n + 11


def editing(p, maker, d):
    """Every change one engine makes to a key must look the same and work in the other."""
    other = "rust" if maker == "java" else "java"
    a, b = Side(maker, d), Side(other, d)
    n = 0

    def share(want):
        nonlocal n
        a("export", fpr, "--out", d / "pub")
        t = described([a, b], d / "pub")
        if want not in t:
            raise AssertionError(f"{want!r} not in\n{t}")
        a("export-secret", fpr, "--out", d / "sec")
        b("import", d / "sec")
        n += 1

    fpr = made(a, p, "First", "--expires", "2090-01-02")
    version4 = "v4" in p
    body = d / "body"
    body.write_bytes(b"content")
    a("encrypt", body, "--to", fpr, "--sign", fpr, "--out", d / "early")
    share("expires 2090-01-02")
    a("add-name", fpr, "Second <s@example.org>", "--main")
    between = f"Name: Old {p[4:]} (revoked)\n" if p.startswith("old ") else ""
    share(f"Name: Second <s@example.org> (main)\n{between}Name: First\n")
    a("revoke-name", fpr, "First")
    share("Name: First (revoked)")
    a("expiry", fpr, "never")
    share("never expires")
    old = [l for l in a("inspect-key", fpr).decode().split("\n") if l.startswith("  ")]
    old = "".join([l for l in old if len(l.split()) > 9 and len(l.split()[0]) == 4 and l.strip().isupper()][-1].split())
    new = a("add-subkey", fpr, "mlkem768", "--replaces", old, "--expires", "2091-02-03").decode().split()[-1]
    share("it was revoked (replaced)")
    a("expiry", fpr, "2092-03-04", "--subkey", new)
    share("expires 2092-03-04")
    sig = "p521-sign" if version4 else "mldsa87"
    s2 = a("add-subkey", fpr, sig).decode().split()[-1]
    share("Confirmed by the signing part itself.")
    b("sign", body, "--sign", fpr, "--out", d / "sig")
    a("verify", d / "sig", body)
    a("revoke-subkey", fpr, s2, "--compromised", "--reason", "lost")
    share(", revoked\n")
    b("verify", d / "early", code=2)
    # The old message still opens; new ones go to the new part.
    b("decrypt", d / "early", "--out", d / "o1")
    b("encrypt", body, "--to", fpr, "--sign", fpr, "--out", d / "late")
    a("decrypt", d / "late", "--out", d / "o2")
    if version4:
        a("add-subkey", fpr, "mldsa65", code=2)
        b("add-subkey", fpr, "mlkem1024", code=2)

    # Certifying a key of the other side.
    theirs = b("generate", "v4-p384", "Friend").decode().split()[-1]
    b("export", theirs, "--out", d / "friend")
    a("import", d / "friend")
    a("certify", theirs, "--sign", fpr)
    if "certified by Second <s@example.org>" not in a("inspect-key", theirs).decode():
        raise AssertionError("private certification not shown")
    a("export", theirs, "--out", d / "friend2")
    if "certified by" in described([a, b], d / "friend2"):
        raise AssertionError("a private certification left the device")
    a("certify", theirs, "--sign", fpr, "--public")
    a("export", theirs, "--out", d / "friend3")
    if "certified by Second" not in described([a, b], d / "friend3"):
        raise AssertionError("certification not shown")
    a("certify", theirs, "--sign", fpr, "--withdraw")
    a("export", theirs, "--out", d / "friend4")
    if "certified by" in described([a, b], d / "friend4"):
        raise AssertionError("withdrawn certification still shown")

    a("revocation-certificate", fpr, "--out", d / "rev")
    b("import", d / "rev")
    b("export", fpr, "--out", d / "pub")
    if "! The key was revoked (no reason given)" not in described([a, b], d / "pub"):
        raise AssertionError("revocation certificate had no effect")
    b("encrypt", body, "--to", fpr, "--out", d / "x", code=2)
    return n + 14


def options(maker, _, d):
    """The less common ways to write a message."""
    a, b = Side(maker, d), Side("rust" if maker == "java" else "java", d)
    new, old = (a("generate", p, f"Alice {p}").decode().split()[-1] for p in ("mldsa65", "v4-p384"))
    bob = b("generate", "max", "Bob").decode().split()[-1]
    for x, y, keys in ((a, b, (new, old)), (b, a, (bob,))):
        for k in keys:
            x("export", k, "--out", d / "pub")
            y("import", d / "pub")
    body, text, crlf = d / "body", d / "text", d / "crlf"
    body.write_bytes(BODY)
    text.write_bytes(b"one\ntwo\n")
    crlf.write_bytes(b"one\r\ntwo\r\n")
    both = ("--sign", new, "--sign", old)
    until = ("--signature-expires", "2090-01-02")

    def opened(*args, by=b, want=BODY, **kw):
        a("encrypt", body, "--out", d / "m", *args, pw=kw.get("write"))
        by("decrypt", d / "m", "--out", d / "o", pw=kw.get("read"))
        same((d / "o").read_bytes(), want, str(args))
        return (d / "m").stat().st_size

    opened("--to", bob, *both, *until)
    opened("--to", bob, "--hide-recipients", *both, write="word")
    opened("--to", bob, "--to", old, "--hide-recipients", *both)
    (d / "secret-more").write_text("more")
    c = Side(b.engine, d / "stranger")
    c("import", d / "pub", code=0)
    a("encrypt", body, "--password-file", d / "secret-more", "--out", d / "m", pw="word")
    for p in ("more", "word"):
        c("decrypt", d / "m", "--out", d / "o", pw=p)
    c("decrypt", d / "m", "--out", d / "o", pw="none", code=2)
    body.write_bytes(BODY[:300] * 1000)
    small = opened("--to", bob, "--compress", *both, want=BODY[:300] * 1000)
    if small > 100_000:
        raise AssertionError(f"not compressed: {small}")
    opened("--to", bob, "--no-padding", want=BODY[:300] * 1000)
    for how, other in (("--text", 0), ("--binary", 1)):
        a("sign", text, *both, *until, how, "--out", d / "s")
        b("verify", d / "s", text)
        b("verify", d / "s", crlf, code=other)
    a("clearsign", text, *both, *until, "--out", d / "c")
    b("verify", d / "c")
    return 17


def vectors(_, __, d):
    """Keys other people made, including odd and damaged ones."""
    sides = [Side(e, d) for e in ENGINES]
    n = 0
    for f in sorted((ROOT / "interop/vectors").rglob("*key*.asc")) + sorted((ROOT / "interop/vectors").rglob("*cert*.asc")):
        try:
            t = sides[0]("inspect-key", f)
        except AssertionError:
            sides[1]("inspect-key", f, code=2)
        else:
            described(sides, f)
        n += 1
    return n


def gpg_v4(engine, p, d):
    """A version 4 key made by Hexad, used by GnuPG."""
    e = Side(engine, d)
    gh = pathlib.Path(tempfile.mkdtemp(prefix="hxg"))
    gh.chmod(0o700)

    def gpg(*args, code=0):
        r = subprocess.run(["gpg", "--homedir", str(gh), "--batch", "--yes", "--pinentry-mode", "loopback",
                            "--passphrase", "pass", "--trust-model", "always", *map(str, args)], capture_output=True)
        if (r.returncode != 0) != (code != 0):
            raise AssertionError(f"gpg {args}: exit {r.returncode}\n{r.stderr.decode()[-500:]}")
        return r.stdout

    try:
        fpr = e("generate", p, "New <new@example.org>").decode().split()[-1]
        e("add-name", fpr, "Other <other@example.org>", "--main")
        e("expiry", fpr, "2090-01-02")
        e("export", fpr, "--out", d / "pub")
        gpg("--import", d / "pub")
        listing = gpg("--with-colons", "-k", fpr).decode()
        if "Other <other@example.org>" not in listing or "uid:-" not in listing.replace("uid:u", "uid:-"):
            raise AssertionError(listing)
        body = d / "body"
        body.write_bytes(BODY)
        gpg("-o", d / "g1", "-r", fpr, "--encrypt", body)
        e("decrypt", d / "g1", "--out", d / "o1")
        same((d / "o1").read_bytes(), BODY, "from gpg")
        e("sign", body, "--sign", fpr, "--out", d / "s")
        gpg("--verify", d / "s", body)
        # An unprotected secret key: GnuPG 2.4 cannot read ones locked with Argon2id.
        (d / "secret-").write_text("")
        (d / "secret-new").write_text("")
        e("passphrase", fpr, "--new-passphrase-file", d / "secret-new")
        e("export-secret", fpr, "--out", d / "sec")
        gpg("--import", d / "sec")
        e("encrypt", body, "--to", fpr, "--sign", fpr, "--out", d / "m", key="")
        same(gpg("--decrypt", d / "m"), BODY, "to gpg")
        gpg("-o", d / "g2", "-u", fpr, "--detach-sign", body)
        e("verify", d / "g2", body)
        e("encrypt", body, "--to", fpr, "--hide-recipients", "--compress", "--sign", fpr, "--out", d / "m2", key="")
        same(gpg("--decrypt", d / "m2"), BODY, "hidden recipient, to gpg")
        gpg("-o", d / "g3", "-R", fpr, "--sign", "-u", fpr, "--encrypt", body)
        e("decrypt", d / "g3", "--out", d / "o3", key="")
        same((d / "o3").read_bytes(), BODY, "hidden recipient, from gpg")
        e("revocation-certificate", fpr, "--out", d / "rev", key="")
        gpg("--trust-model", "pgp", "--import", d / "rev")
        if not any(l.startswith("pub:r") for l in gpg("--with-colons", "-k", fpr).decode().split("\n")):
            raise AssertionError("GnuPG does not accept the revocation certificate")
        return 13
    finally:
        subprocess.run(["gpgconf", "--homedir", str(gh), "--kill", "gpg-agent"], capture_output=True)
        shutil.rmtree(gh, ignore_errors=True)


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
        described([e, Side("rust" if engine == "java" else "java", d)], d / "sec")
        # Expiry and post-quantum encryption for a key that GnuPG made; it must still be able to read the result.
        e("expiry", fpr, "2090-01-02")
        e("export", fpr, "--out", d / "pub")
        gpg("--import", d / "pub")
        if ":3786998400:" not in gpg("--with-colons", "-k", fpr).decode():
            raise AssertionError("GnuPG does not see the new expiry date")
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
        e("add-subkey", fpr, "mlkem768")
        e("encrypt", body, "--to", fpr, "--out", d / "e5")
        e("decrypt", d / "e5", "--out", d / "o5")
        gpg("--decrypt", d / "e5", code=1)
        e("export", fpr, "--out", d / "pub2")
        gpg("--import", d / "pub2")
        gpg("-o", d / "g5", "-r", fpr, "--encrypt", body)
        e("decrypt", d / "g5", "--out", d / "o6")
        return 18
    finally:
        subprocess.run(["gpgconf", "--homedir", str(gh), "--kill", "gpg-agent"], capture_output=True)
        shutil.rmtree(gh, ignore_errors=True)


def main():
    base = pathlib.Path(tempfile.mkdtemp(prefix="hexad-interop-"))
    jobs = {}
    wanted = lambda name: len(sys.argv) < 2 or any(w in name for w in sys.argv[1:])
    with concurrent.futures.ThreadPoolExecutor(int(os.environ.get('JOBS', 4))) as ex:
        def start(name, f, x, y):
            if wanted(name):
                d = base / name.replace(" ", "-").replace(",", "")
                d.mkdir()
                jobs[ex.submit(f, x, y, d)] = name

        for p in PROFILES + [f"old {t}" for t in OLD]:
            for maker in ENGINES:
                start(f"{p}, made by {maker}", profile, p, maker)
        for p in ("max", "mldsa65", "v4-p521", "old curve448", "old v4"):
            for maker in ENGINES:
                start(f"editing {p} with {maker}", editing, p, maker)
        for engine in ENGINES:
            for algo in ("rsa3072", "future-default"):
                start(f"{engine} with gpg, {algo}", gpg_case, engine, algo)
            for p in ("v4-p521", "v4-p384"):
                start(f"{engine} with gpg, own {p} key", gpg_v4, engine, p)
            start(f"deprecated types with {engine}", refused, engine, None)
            start(f"message options with {engine}", options, engine, None)
        start("descriptions of keys by others", vectors, None, None)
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
