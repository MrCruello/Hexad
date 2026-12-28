package app.hexad.android

import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.view.WindowManager
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isRoot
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

    private fun until(what: String, ok: () -> Boolean) {
        try { ui.waitUntil(60_000) { shadowOf(android.os.Looper.getMainLooper()).idle(); ok() } }
        catch (e: Throwable) { shot("failure"); throw AssertionError("never happened: $what", e) }
    }

    private fun see(text: String) =
        until(text) { ui.onAllNodes(hasText(text, substring = true)).fetchSemanticsNodes().isNotEmpty() }

    private fun button(text: String): SemanticsNodeInteraction {
        until("button $text") { ui.onAllNodes(hasText(text) and hasClickAction()).fetchSemanticsNodes().isNotEmpty() }
        // The navigation bar comes last on a page, so a page's own button is the first match.
        return ui.onAllNodes(hasText(text) and hasClickAction())[0]
    }

    private fun press(text: String) { val b = button(text); try { b.performScrollTo() } catch (_: AssertionError) { }; b.performClick() }

    private fun field(label: String, value: String) {
        until("field $label") { ui.onAllNodes(hasText(label) and hasSetTextAction()).fetchSemanticsNodes().isNotEmpty() }
        val f = ui.onAllNodes(hasText(label) and hasSetTextAction()).onLast()
        f.performScrollTo()
        f.performTextReplacement(value)
    }

    private fun noDialog() = until("dialog closed") { ui.onAllNodes(isDialog()).fetchSemanticsNodes().isEmpty() }

    private fun shot(name: String) {
        val dir = System.getProperty("hexad.shots", "")!!
        if (dir.isEmpty()) return
        ui.waitForIdle()
        val b = ui.onAllNodes(isRoot()).onLast().captureToImage().asAndroidBitmap()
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
        press("New key")
        field("Name", "Alice")
        field("Email (optional)", "alice@example.org")
        press("Create key")
        see("tick \"Use no passphrase\"")
        field("Passphrase", pass)
        field("Repeat it", "wrong")
        press("Create key")
        see("The two passphrases are different.")
        field("Repeat it", pass)
        shot("2-new")
        press("Create key")
        noDialog()
        see("Fingerprint".let { "Post-quantum" })
        shot("3-key")
        val alice = model.keys.single()
        assertTrue(alice.postQuantum() && alice.passphraseProtected() && alice.verified())
        assertNull(alice.expires())
        until("fingerprint is read out") {
            ui.onAllNodes(hasContentDescription(alice.prettyFingerprint(), substring = true)).fetchSemanticsNodes().isNotEmpty()
        }

        press("All keys")
        press("Import")
        field("Key text", friend.exportPublic(carol.fingerprint()))
        press2("Import")
        noDialog()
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
        shot("4-encrypt")
        val message = model.encrypt.outcome!!.text!!
        val plain = ByteArrayOutputStream()
        val r = engine.decrypt(message.byteInputStream(), plain, null, null)
        assertEquals("Grüße, 世界", plain.toString("UTF-8"))
        assertEquals(SignatureResult.Status.VALID_UNVERIFIED, r.signatures().single().status())

        // A message shared from another app opens on the right page.
        val o = ByteArrayOutputStream()
        engine.encrypt("Hello Alice".byteInputStream(), o, listOf(alice.fingerprint()), null, carol.fingerprint(), null, null, true)
        ui.runOnIdle { model.receiveText(o.toString("US-ASCII")) }
        field("Passphrase of Alice <alice@example.org>", pass)
        press("Decrypt")
        see("Valid signature from a verified key")
        see("Hello Alice")
        shot("5-decrypt")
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

        // Key care.
        ui.runOnIdle { model.page = Page.KEYS; model.selected = alice.fingerprint() }
        press("Change expiry")
        field("Expiry date (optional)", "soon")
        field("Passphrase", pass)
        press("Change")
        see("Write the expiry date as year-month-day")
        field("Expiry date (optional)", "2040-06-01")
        press("Change")
        noDialog()
        assertTrue(model.key(alice.fingerprint())!!.expires().toInstant().toString().startsWith("2040-06-0"))
        press("Change passphrase")
        field("Current passphrase", pass)
        field("New passphrase", "second")
        field("Repeat it", "second")
        press("Change")
        noDialog()
        press("Revoke")
        field("Passphrase", "second")
        press2("Revoke")
        noDialog()
        see("This key was withdrawn")
        shot("6-revoked")
        assertEquals(KeyInfo.Status.REVOKED, model.key(alice.fingerprint())!!.status())
        press("Delete")
        press2("Delete")
        noDialog()
        until("key gone") { model.keys.size == 1 }
    }

    /** The confirming button of a dialog that has the same label as the button behind it. */
    private fun press2(text: String) {
        val m = hasText(text) and hasClickAction() and androidx.compose.ui.test.hasAnyAncestor(isDialog())
        until("dialog button $text") { ui.onAllNodes(m).fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(m).performClick()
    }

    @Test fun nothingLeaksOutOfTheApp() {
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
