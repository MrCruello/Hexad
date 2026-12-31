package app.hexad.android

import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.view.WindowManager
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onLast
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.core.app.ApplicationProvider
import app.hexad.core.Engine
import app.hexad.core.KeyInfo
import app.hexad.core.KeyProfile
import app.hexad.core.Keyring
import app.hexad.core.SignatureResult
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File

/** Drives the real screens and exchanges messages with a second keyring that stands for another person. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "w411dp-h891dp-xhdpi")
class AppTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()
    @get:Rule val tmp = TemporaryFolder()

    private val pass = "correct horse"
    private val model get() = androidx.lifecycle.ViewModelProvider(ui.activity)[Model::class.java]

    private fun step() {
        shadowOf(android.os.Looper.getMainLooper()).idle()
        ui.waitForIdle()
    }

    private fun until(what: String, ok: () -> Boolean) {
        val end = System.currentTimeMillis() + 60_000
        while (true) {
            step()
            if (ok()) return
            if (System.currentTimeMillis() > end) { shot("failure"); throw AssertionError("never happened: $what") }
            Thread.sleep(20)
        }
    }

    private fun see(text: String) =
        until(text) { ui.onAllNodes(hasText(text, substring = true)).fetchSemanticsNodes().isNotEmpty() }

    private fun button(text: String): SemanticsNodeInteraction {
        until("button $text") { ui.onAllNodes(hasText(text) and hasClickAction()).fetchSemanticsNodes().isNotEmpty() }
        // The navigation bar comes last on a page, so a page's own button is the first match.
        return ui.onAllNodes(hasText(text) and hasClickAction())[0]
    }

    private fun press(text: String) { val b = button(text); try { b.performScrollTo() } catch (_: AssertionError) { }; step(); b.performClick(); step() }

    private fun field(label: String, value: String) {
        until("field $label") { ui.onAllNodes(hasText(label) and hasSetTextAction()).fetchSemanticsNodes().isNotEmpty() }
        val f = ui.onAllNodes(hasText(label) and hasSetTextAction()).onLast()
        f.performScrollTo()
        step()
        f.performTextReplacement(value)
        step()
    }

    private fun shot(name: String) {
        val dir = System.getProperty("hexad.shots", "")!!
        if (dir.isEmpty()) return
        repeat(5) { step() }
        val dialog = org.robolectric.shadows.ShadowDialog.getLatestDialog()?.takeIf { it.isShowing }
        val v = (dialog?.window ?: ui.activity.window).decorView
        val b = Bitmap.createBitmap(v.width, v.height, Bitmap.Config.ARGB_8888)
        ui.runOnUiThread { v.draw(android.graphics.Canvas(b)) }
        File(dir, "android-$name.png").outputStream().use { b.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    private fun page(p: Page) = ui.runOnIdle { model.page = p }

    private fun provide(name: String, data: ByteArray): Uri {
        val u = Uri.parse("content://other.app/$name")
        shadowOf(ui.activity.contentResolver).registerInputStreamSupplier(u) { ByteArrayInputStream(data) }
        return u
    }

    @Test fun everythingWorksOnThePhone() {
        val friend = Keyring(tmp.newFolder("friend"))
        val engine = Engine(friend)
        val carol = friend.generate(KeyProfile.MLDSA87, "Carol <carol@example.org>", null, null)

        see("No keys yet"); shot("1-empty")
        // Dialogs are tested on a device (android/device-test.py): here their text cursor keeps Compose busy forever.
        ui.runOnIdle {
            val k = model.ring.generate(KeyProfile.DEFAULT, "Alice <alice@example.org>", pass.toCharArray(), null)
            model.refresh()
            model.selected = k.fingerprint()
        }
        see("Post-quantum")
        shot("2-key")
        val alice = model.keys.single()
        assertTrue(alice.postQuantum() && alice.passphraseProtected() && alice.verified())
        assertNull(alice.expires())
        until("fingerprint is read out") {
            ui.onAllNodes(hasContentDescription(alice.prettyFingerprint(), substring = true)).fetchSemanticsNodes().isNotEmpty()
        }

        press("All keys")
        ui.runOnIdle { model.ring.importKeys(friend.exportPublic(carol.fingerprint()).byteInputStream()); model.refresh() }
        see("Carol <carol@example.org>")
        press("Carol <carol@example.org>")
        press("Mark as verified")
        see("You marked this fingerprint as verified.")
        friend.importKeys(model.ring.exportPublic(alice.fingerprint()).byteInputStream())

        page(Page.ENCRYPT)
        field("Text to encrypt", "Grüße, 世界")
        press("Carol <carol@example.org>")
        see("Every recipient key resists")
        ui.runOnIdle { model.encrypt.signer = alice.fingerprint() }
        field("Passphrase of the signing key", "nope")
        press("Encrypt")
        see("Wrong passphrase for this key.")
        field("Passphrase of the signing key", pass)
        press("Encrypt")
        see("-----BEGIN PGP MESSAGE-----")
        shot("3-encrypt")
        val message = model.encrypt.outcome!!.text!!
        val plain = ByteArrayOutputStream()
        val r = engine.decrypt(message.byteInputStream(), plain, null, null)
        assertEquals("Grüße, 世界", plain.toString("UTF-8"))
        assertEquals(SignatureResult.Status.VALID_UNVERIFIED, r.signatures().single().status())

        // Two signers, hidden recipient, a second password and an expiry date.
        ui.runOnIdle {
            val second = model.ring.generate(KeyProfile.V4_P384, "Second", null, null)
            friend.importKeys(model.ring.exportPublic(second.fingerprint()).byteInputStream())
            model.refresh()
            model.encrypt.also[second.fingerprint()] = ""
            model.morePasswords.add("two")
            model.hideRecipients = true
            model.compress = true
            model.encrypt.signatureExpires = "2090-01-02"
        }
        press("More options")
        see("Do not say who can open it")
        shot("3b-options")
        press("Encrypt")
        until("second message") { model.encrypt.outcome?.text.let { it != null && it != message } }
        val both = model.encrypt.outcome!!.text!!
        assertEquals(listOf("hidden recipient"), engine.inspect(both.byteInputStream()).recipients())
        val again = engine.decrypt(both.byteInputStream(), ByteArrayOutputStream(), null, "two".toCharArray())
        assertEquals(2, again.signatures().count { it.status().isValid })
        press("Fewer options")
        ui.runOnIdle {
            model.encrypt.also.clear(); model.morePasswords.clear(); model.hideRecipients = false
            model.encrypt.signatureExpires = "soon"; model.encrypt()
            assertTrue(model.encrypt.error!!.contains("year-month-day"))
            model.encrypt.signatureExpires = ""
        }

        // A message shared from another app opens on the right page.
        val o = ByteArrayOutputStream()
        engine.encrypt("Hello Alice".byteInputStream(), o, listOf(alice.fingerprint()), null, carol.fingerprint(), null, null, true)
        ui.runOnIdle { model.receiveText(o.toString("US-ASCII")) }
        field("Passphrase of Alice <alice@example.org>", pass)
        press("Decrypt")
        see("Valid signature from a verified key")
        see("Hello Alice")
        shot("4-decrypt")
        press("Copy")
        ui.runOnIdle {
            val clip = ui.activity.getSystemService(ClipboardManager::class.java).primaryClip!!
            assertEquals("Hello Alice", clip.getItemAt(0).text)
            assertTrue(clip.description.extras.getBoolean("android.content.extra.IS_SENSITIVE"))
        }

        // Files.
        val data = ByteArray(1_500_000).also { java.util.Random(1).nextBytes(it) }
        ui.runOnIdle { model.receiveFiles(listOf(provide("photo.bin", data))) }
        see("photo.bin")
        press("Encrypt")
        see("photo.bin.pgp")
        val enc = model.encrypt.outcome!!.files.single()
        val back = tmp.root.resolve("back.bin")
        enc.inputStream().use { engine.decryptFile(it, back, null, null) }
        assertArrayEquals(data, back.readBytes())

        val forAlice = ByteArrayOutputStream()
        engine.encrypt(data.inputStream(), forAlice, listOf(alice.fingerprint()), null, null, null, "photo.bin", false)
        ui.runOnIdle { model.receiveFiles(listOf(provide("photo.bin.pgp", forAlice.toByteArray()))) }
        field("Passphrase of Alice <alice@example.org>", pass)
        press("Decrypt")
        see("Not signed")
        val got = model.decrypt.outcome!!.files.single()
        assertEquals("photo.bin", got.name)
        assertArrayEquals(data, got.readBytes())

        val bad = forAlice.toByteArray().also { it[it.size / 2] = (it[it.size / 2] + 1).toByte() }
        ui.runOnIdle { model.receiveFiles(listOf(provide("bad.pgp", bad))) }
        field("Passphrase of Alice <alice@example.org>", pass)
        press("Decrypt")
        see("damaged or was altered")
        assertNull(model.decrypt.outcome)
        assertTrue(ui.activity.cacheDir.walk().none { it.isFile && it.name == "bad" })

        // Signing.
        page(Page.SIGN)
        field("Text to sign", "- agreed")
        field("Passphrase of the signing key", pass)
        press("Sign")
        see("-----BEGIN PGP SIGNED MESSAGE-----")
        val signed = model.sign.outcome!!.text!!
        assertEquals(SignatureResult.Status.VALID_UNVERIFIED, engine.verifyCleartext(signed).signatures().single().status())
        ui.runOnIdle { model.receiveText(signed.replace("agreed", "refused")) }
        press("Verify")
        see("INVALID signature")

        ui.runOnIdle {
            model.ring.revoke(alice.fingerprint(), pass.toCharArray(), false, "")
            model.refresh()
            model.page = Page.KEYS
            model.selected = alice.fingerprint()
        }
        see("This key was withdrawn")
        shot("5-revoked")
        assertEquals(KeyInfo.Status.REVOKED, model.key(alice.fingerprint())!!.status())

        // A key made by 1.1.0 is flagged, warns and still works.
        val dir = java.io.File("../../interop/vectors/deprecated")
        val old = dir.resolve("hexad-v4.asc").inputStream().use { model.ring.importKeys(it) }.single()
        ui.runOnIdle { model.refresh(); model.selected = old.fingerprint() }
        see("Create a new key, send it to your contacts")
        shot("6-deprecated")
        ui.runOnIdle { model.selected = null }
        see("${old.shortId()}, not verified, deprecated")
        page(Page.ENCRYPT)
        ui.runOnIdle { model.recipients.clear(); model.recipients.add(old.fingerprint()); model.encrypt.signer = old.fingerprint() }
        see("Encryption to these keys relies on algorithms")
        see("This key signs with a deprecated algorithm")
        shot("6b-encrypt")
        ui.runOnIdle { model.receiveText(dir.resolve("hexad-v4.message.asc").readText()) }
        field("Passphrase of Old v4", "correct horse")
        press("Decrypt")
        see("Ed25519 is deprecated")
        see("made by 1.1.0")
        shot("6c-decrypt")
    }

    @Test fun nothingLeaksOutOfTheApp() {
        step()
        assertTrue(ui.activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
        val c = ApplicationProvider.getApplicationContext<HexadApp>()
        val info = c.packageManager.getPackageInfo(c.packageName, android.content.pm.PackageManager.GET_PERMISSIONS)
        assertFalse(info.requestedPermissions.orEmpty().any { it.startsWith("android.permission") })
        assertEquals(0, info.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_ALLOW_BACKUP)
        // Another app must not be able to make this one read its own private files, or escape by a file name.
        val own = File(c.filesDir, "keys/secret").toURI().toString()
        ui.runOnIdle {
            ui.activity.startActivity(Intent())
            val i = Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_STREAM, Uri.parse(own))
            MainActivity::class.java.getDeclaredMethod("receive", Intent::class.java).apply { isAccessible = true }.invoke(ui.activity, i)
        }
        ui.waitForIdle()
        assertTrue(model.encrypt.files.isEmpty() && model.decrypt.files.isEmpty())
        assertEquals("x", model.picked(Uri.parse("content://a/..%2F..%2Fx")).name)
        assertEquals("file", model.picked(Uri.parse("content://a/..")).name)
    }
}
