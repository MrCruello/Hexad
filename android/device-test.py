#!/usr/bin/env python3
"""Tests the app's dialogs on a device or emulator through what is on the screen.

Usage: device-test.py [ADB [APK]]    Install the APK first. With APK, it also checks that an update keeps the keys.
This deletes the app's data, so never use it on a phone with keys.
An emulator without hardware acceleration needs several minutes, because creating a key is slow there.
"""
import html, re, subprocess, sys, time

ADB = sys.argv[1] if len(sys.argv) > 1 else 'adb'
APP = 'app.hexad.android'


def sh(*a):
    return subprocess.run([ADB, 'shell', *a], capture_output=True, text=True, timeout=180).stdout


def nodes():
    sh('uiautomator dump /sdcard/d.xml')
    out = []
    for m in re.findall(r'<node [^>]*>', sh('cat /sdcard/d.xml')):
        def g(k):
            f = re.search(f' {k}="([^"]*)"', m)
            return html.unescape(f[1]) if f else ''
        out.append((g('text') or g('content-desc'), list(map(int, re.findall(r'\d+', g('bounds'))))))
    return [n for n in out if n[0]]


def see(t, secs=60):
    end = time.time() + secs
    while True:
        n = nodes()
        if any(t in x[0] for x in n):
            return n
        if time.time() > end:
            sys.exit(f'never appeared: {t!r}; on screen: {[x[0] for x in n]}')


def tap(t, last=False):
    if 'mInputShown=true' in sh('dumpsys input_method'):  # The keyboard would swallow the tap.
        sh('input keyevent 111')
        time.sleep(1.5)
    for _ in range(14):
        hit = [b for x, b in nodes() if x == t and b[3] - b[1] > 8]
        if hit:
            b = hit[-1 if last else 0]
            sh(f'input tap {(b[0] + b[2]) // 2} {(b[1] + b[3]) // 2}')
            time.sleep(1.5)
            return
        sh('input swipe 540 1150 540 650 600')
        time.sleep(1)
    sys.exit(f'not found: {t!r}')


def fill(label, text):
    tap(label)
    sh('input text "%s"' % text.replace(' ', '%s'))
    sh('input keyevent 111')  # Escape closes the keyboard but not the dialog.
    time.sleep(1.5)


def ok(t, since):
    print(f'ok   {t} ({time.time() - since:.0f} s)', flush=True)


sh(f'pm clear {APP}')
sh(f'am start -W -n {APP}/.MainActivity')
t = time.time()
see('No keys yet')
tap('New key')
fill('Name', 'Alice')
fill('Passphrase', 'one')
fill('Repeat it', 'two')
tap('Create key')
see('The two passphrases are different.')
ok('different passphrases are refused', t)
t = time.time()
tap('Cancel')
tap('New key')
fill('Name', 'Alice')
fill('Passphrase', 'one')
fill('Repeat it', 'one')
tap('Create key')
see('Fingerprint', 900)
see('Post-quantum')
ok('post-quantum key created', t)
t = time.time()
tap('Change expiry')
fill('Expiry date (optional)', '2040-06-01')
fill('Passphrase', 'wrong')
tap('Change')
see('Wrong passphrase for this key.', 700)
ok('wrong passphrase is refused', t)
t = time.time()
tap('Cancel')
tap('Change expiry')
fill('Expiry date (optional)', '2040-06-01')
fill('Passphrase', 'one')
tap('Change')
time.sleep(5)
see('2040', 700)
ok('expiry changed', t)
t = time.time()
tap('Structure')
see('Key structure')
see('ML-DSA-87+Ed448, security category 5 of 5', 120)
tap('Close')
ok('structure is shown', t)
t = time.time()
tap('Names')
tap('Add a name')
fill('Name', 'Work')
fill('Passphrase', 'one')
tap('Add')
see('Main name', 700)
see('Work', 700)
tap('Close')
ok('name added', t)
t = time.time()
tap('Subkeys')
tap('Add a subkey')
fill('Passphrase', 'one')
tap('Add')
time.sleep(5)
see('ML-KEM-1024+X448 (encrypt)', 700)
tap('Close')
ok('subkey added', t)
t = time.time()
tap('Encrypt')
tap('Structure of Alice')
see('Key structure')
tap('Add as recipient')
sh('input swipe 540 1150 540 350 600')
see('Every recipient key resists', 120)
ok('structure opens from the recipient list and adds the key', t)
t = time.time()
tap('Keys')
time.sleep(2)
tap('Revoke')
fill('Passphrase', 'one')
tap('Revoke', last=True)
see('(not in use)', 700)  # The banner itself is above, scrolled out of view.
ok('key revoked', t)
t = time.time()
if len(sys.argv) > 2:  # On Android 8 an update after "Clear storage" can delete the keys, see Model.kt.
    print(subprocess.run([ADB, 'install', '-r', sys.argv[2]], capture_output=True, text=True).stdout.strip())
sh(f'am force-stop {APP}')
sh(f'am start -W -n {APP}/.MainActivity')
see('Keys')
time.sleep(4)
sh('input keyevent 111')  # After key input Android focuses the first field and opens the keyboard.
time.sleep(2)
tap('Keys')
see('revoked')
ok('keys survive a restart', t)
t = time.time()
tap('Alice')
see('Fingerprint')
tap('Delete')
tap('Delete', last=True)
see('No keys yet')
ok('key deleted', t)
