package app.hexad.android

import android.app.Application
import android.net.Uri
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.Os
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import app.hexad.core.DecryptResult
import app.hexad.core.Engine
import app.hexad.core.HexadException
import app.hexad.core.KeyInfo
import app.hexad.core.Keyring
import app.hexad.core.MessageInfo
import app.hexad.core.MessageOptions
import app.hexad.core.SignatureResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException

enum class Page(val label: String, val icon: Int) {
    ENCRYPT("Encrypt", R.drawable.ic_encrypt),
    DECRYPT("Decrypt", R.drawable.ic_decrypt),
    SIGN("Sign", R.drawable.ic_sign),
    KEYS("Keys", R.drawable.ic_keys),
}

/** A file the user picked. */
class Picked(val uri: Uri, val name: String)

/** What a job produced: text, or files in the app's private cache that the user can save or share. */
class Outcome(
    val note: Pair<Tone, String>? = null,
    val signatures: List<SignatureResult>? = null,
    val encrypted: DecryptResult? = null,
    val text: String? = null,
    val textName: String = "message.txt",
    val secretText: Boolean = false,
    val files: List<File> = emptyList(),
)

enum class Tone { PLAIN, GOOD, WARN, BAD }

/** Text or files on one page, plus the state of its job. */
class Work {
    var text by mutableStateOf("")
    var useFiles by mutableStateOf(false)
    val files = mutableStateListOf<Picked>()
    var busy by mutableStateOf<String?>(null)
    var error by mutableStateOf<String?>(null)
    var outcome by mutableStateOf<Outcome?>(null)
    var signer by mutableStateOf<String?>(null)
    var signerPass by mutableStateOf("")
    var more by mutableStateOf(false)
    /** Further signing keys with what was typed as their passphrase. */
    val also = mutableStateMapOf<String, String>()
    var signatureExpires by mutableStateOf("")

    fun reset() { error = null; outcome = null }
}

/**
 * Android finds the cache folders it empties, at an update or on "Clear cache", by inode numbers noted on the app's data
 * folder. After "Clear storage" these are out of date, and the folder with the keys can get such a number. Android 8
 * then deletes the keys at the next update. Without the notes it goes by the folders' names.
 */
private fun forgetCacheMarks(app: Application) {
    for (name in listOf("user.inode_cache", "user.inode_code_cache")) {
        try { Os.removexattr(app.dataDir.path, name) } catch (_: ErrnoException) { /* Not there, or already right. */ }
    }
}

class Model(app: Application) : AndroidViewModel(app) {
    val ring = Keyring(File(app.filesDir, "keys").also { forgetCacheMarks(app) })
    val engine = Engine(ring)
    private val out = File(app.cacheDir, "shared")

    var page by mutableStateOf(Page.ENCRYPT)
    var keys by mutableStateOf(emptyList<KeyInfo>())
        private set
    var selected by mutableStateOf<String?>(null)
    var message by mutableStateOf<String?>(null)

    val encrypt = Work()
    val decrypt = Work()
    val sign = Work()

    val recipients = mutableStateListOf<String>()
    var password by mutableStateOf("")
    var armor by mutableStateOf(false)
    val morePasswords = mutableStateListOf<String>()
    var hideRecipients by mutableStateOf(false)
    var hideSize by mutableStateOf(true)
    var compress by mutableStateOf(false)
    var textSignature by mutableStateOf(false)

    var info by mutableStateOf<MessageInfo?>(null)
    var original by mutableStateOf<Picked?>(null)
    var keyPass by mutableStateOf("")
    var messagePassword by mutableStateOf("")
    private var looking: Job? = null

    init {
        // Results of an earlier run, possibly decrypted, are not kept.
        out.deleteRecursively()
        refresh()
        if (keys.isEmpty()) page = Page.KEYS
        if (ring.loadProblems().isNotEmpty()) message = ring.loadProblems().joinToString("\n")
    }

    override fun onCleared() { out.deleteRecursively() }

    fun refresh() {
        keys = ring.list()
        recipients.retainAll(keys.filter { it.canEncrypt() }.map { it.fingerprint() }.toSet())
    }

    fun key(fpr: String?): KeyInfo? = keys.firstOrNull { it.fingerprint() == fpr }

    fun words(e: Throwable): String = when (e) {
        is HexadException -> e.message ?: "Failed."
        is OutOfMemoryError -> "There is not enough memory for this. Try a smaller file or the desktop version."
        is IOException, is SecurityException -> "Could not read or write a file: ${e.message}"
        else -> "Something went wrong: $e"
    }

    private fun run(w: Work, doing: String, job: () -> Outcome) {
        if (w.busy != null) return
        w.reset()
        w.busy = doing
        viewModelScope.launch {
            try {
                w.outcome = withContext(Dispatchers.Default) { job() }
            } catch (e: Exception) {
                w.error = words(e)
            } catch (e: OutOfMemoryError) {
                w.error = words(e)
            } finally {
                w.busy = null
                refresh()
            }
        }
    }

    /** For dialogs: null when it worked, otherwise what to tell the user. */
    suspend fun attempt(job: () -> Unit): String? = try {
        withContext(Dispatchers.Default) { job() }
        null
    } catch (e: Exception) {
        words(e)
    } catch (e: OutOfMemoryError) {
        words(e)
    } finally {
        refresh()
    }

    // ---- files ----------------------------------------------------------------------------------------------

    private val resolver get() = getApplication<Application>().contentResolver

    fun picked(uri: Uri): Picked {
        var name = uri.lastPathSegment ?: "file"
        try {
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                if (it.moveToFirst()) name = it.getString(0) ?: name
            }
        } catch (_: RuntimeException) {
            // Another app's provider misbehaves; the address still works as a name.
        }
        // The name comes from another app: it must not be able to point outside our folder.
        name = name.substringAfterLast('/').substringAfterLast('\\').filter { !it.isISOControl() }.take(200)
        return Picked(uri, if (name.isBlank() || name == "." || name == "..") "file" else name)
    }

    fun open(uri: Uri): InputStream =
        (resolver.openInputStream(uri) ?: throw IOException("the file cannot be opened")).buffered()

    /** A new file in a folder of its own, so that equal names do not collide and the name stays as it should be. */
    private fun fresh(name: String): File {
        val dir = File(out, System.nanoTime().toString())
        if (!dir.mkdirs()) throw IOException("no space for the result")
        return File(dir, name)
    }

    suspend fun save(from: File, to: Uri): String? = attempt {
        (resolver.openOutputStream(to, "wt") ?: throw IOException("the target cannot be written")).use { o ->
            from.inputStream().use { it.copyTo(o) }
        }
    }

    suspend fun save(text: String, to: Uri): String? = attempt {
        (resolver.openOutputStream(to, "wt") ?: throw IOException("the target cannot be written")).use {
            it.write(text.toByteArray())
        }
    }

    // ---- encrypt and sign -----------------------------------------------------------------------------------

    private fun chars(w: Work): CharArray? =
        if (key(w.signer)?.passphraseProtected() == true) w.signerPass.toCharArray() else null

    private fun options(w: Work): MessageOptions = MessageOptions().apply {
        val first = w.signer ?: return@apply
        sign(first, chars(w))
        w.also.filter { it.key != first }.forEach { (f, p) -> sign(f, if (key(f)?.passphraseProtected() == true) p.toCharArray() else null) }
        signatureExpires = date(w.signatureExpires)
    }

    fun encrypt() {
        val w = encrypt
        val to = recipients.toList()
        val signer = w.signer
        val asText = armor
        val files = w.files.toList()
        w.reset()
        val opts = try { options(w) } catch (e: HexadException) { w.error = words(e); return }
        opts.to(*to.toTypedArray()).password(password.toCharArray())
        morePasswords.forEach { opts.password(it.toCharArray()) }
        opts.hideRecipients = hideRecipients
        opts.hideSize = hideSize
        opts.compress = compress
        if (to.isEmpty() && opts.passwords.isEmpty()) { w.error = "Choose a recipient or enter a password."; return }
        if (!w.useFiles && w.text.isEmpty()) { w.error = "There is no text to encrypt."; return }
        if (w.useFiles && files.isEmpty()) { w.error = "Choose at least one file."; return }
        val doing = if (signer == null) "Encrypting…" else "Signing and encrypting…"
        val text = w.text
        run(w, doing) {
            if (!w.useFiles) {
                val o = ByteArrayOutputStream()
                engine.encrypt(text.toByteArray().inputStream(), o, opts)
                Outcome(text = o.toString("US-ASCII"), textName = "message.asc")
            } else {
                opts.armor = asText
                Outcome(Tone.GOOD to "Encrypted.", files = files.map { f ->
                    val t = fresh(f.name + if (asText) ".asc" else ".pgp")
                    opts.fileName = f.name
                    open(f.uri).use { i -> t.outputStream().buffered().use { o ->
                        engine.encrypt(i, o, opts)
                    } }
                    t
                })
            }
        }
    }

    fun sign() {
        val w = sign
        w.reset()
        if (w.signer == null) { w.error = "Choose the key to sign with."; return }
        val opts = try { options(w) } catch (e: HexadException) { w.error = words(e); return }
        val asText = textSignature
        val files = w.files.toList()
        val text = w.text
        if (!w.useFiles && text.isEmpty()) { w.error = "There is no text to sign."; return }
        if (w.useFiles && files.isEmpty()) { w.error = "Choose at least one file."; return }
        opts.armor = false
        run(w, "Signing…") {
            if (!w.useFiles) Outcome(text = engine.signCleartext(text, opts), textName = "signed.txt.asc")
            else Outcome(Tone.GOOD to "Signed. Send each .sig file together with its original.", files = files.map { f ->
                fresh(f.name + ".sig").also { t ->
                    t.writeBytes(open(f.uri).use { engine.signDetached(it, asText, opts) })
                }
            })
        }
    }

    // ---- decrypt and verify ---------------------------------------------------------------------------------

    private fun input(): InputStream {
        val f = decrypt.files.firstOrNull()
        return if (!decrypt.useFiles) decrypt.text.toByteArray().inputStream()
        else if (f == null) ByteArray(0).inputStream() else open(f.uri)
    }

    private fun nothing() = if (decrypt.useFiles) decrypt.files.isEmpty() else decrypt.text.isBlank()

    /** Finds out what was pasted or picked, so that the page asks only for what is needed. */
    fun look() {
        looking?.cancel()
        info = null
        original = null
        decrypt.reset()
        if (nothing()) return
        looking = viewModelScope.launch {
            try {
                info = withContext(Dispatchers.Default) { input().use { engine.inspect(it) } }
            } catch (e: HexadException) {
                if (decrypt.useFiles) decrypt.error = words(e)
            } catch (e: IOException) {
                decrypt.error = words(e)
            } catch (e: SecurityException) {
                decrypt.error = words(e)
            }
        }
    }

    fun read() {
        val w = decrypt
        w.reset()
        if (nothing()) { w.error = "Paste a message or choose a file first."; return }
        val kp = keyPass.toCharArray()
        val pw = messagePassword.toCharArray()
        val orig = original
        val file = if (w.useFiles) w.files.firstOrNull() else null
        run(w, "Working…") {
            val i = input().use { engine.inspect(it) }
            when (i.type()) {
                MessageInfo.Type.KEY -> {
                    val got = input().use { ring.importKeys(it) }
                    Outcome(Tone.GOOD to "Imported ${got.joinToString { it.name() }}. It is now in Keys.")
                }
                MessageInfo.Type.CLEARTEXT_SIGNED -> {
                    val r = engine.verifyCleartext(input().use { it.readBytes() }.decodeToString())
                    Outcome(signatures = r.signatures(), text = r.text(), secretText = true)
                }
                MessageInfo.Type.DETACHED_SIGNATURE -> {
                    orig ?: throw HexadException(HexadException.Kind.INVALID_INPUT, "Choose the file this signature belongs to.")
                    val sig = input().use { it.readBytes() }
                    Outcome(signatures = open(orig.uri).use { engine.verifyDetached(it, sig) })
                }
                else -> decrypted(kp, pw, file)
            }
        }
    }

    private fun decrypted(kp: CharArray, pw: CharArray, file: Picked?): Outcome {
        if (file != null) {
            val name = file.name.replace(Regex("(?i)\\.(pgp|gpg|asc)$"), "").ifBlank { "file" }
            val t = fresh(if (name == file.name) "$name.decrypted" else name)
            val r = input().use { engine.decryptFile(it, t, kp, pw) }
            clearSecrets()
            return Outcome(signatures = r.signatures(), encrypted = r, files = listOf(t))
        }
        val o = ByteArrayOutputStream()
        val r = input().use { engine.decrypt(it, o, kp, pw) }
        clearSecrets()
        val bytes = o.toByteArray()
        return try {
            val text = Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString()
            Outcome(signatures = r.signatures(), encrypted = r, text = text, secretText = true)
        } catch (_: CharacterCodingException) {
            val t = fresh("message.bin")
            t.writeBytes(bytes)
            Outcome(signatures = r.signatures(), encrypted = r, files = listOf(t))
        }
    }

    private fun clearSecrets() {
        viewModelScope.launch { keyPass = ""; messagePassword = "" }
    }

    // ---- from other apps ------------------------------------------------------------------------------------

    fun receiveText(text: String) {
        if (text.contains("-----BEGIN PGP")) {
            page = Page.DECRYPT
            decrypt.useFiles = false
            decrypt.text = text
            look()
        } else {
            page = Page.ENCRYPT
            encrypt.useFiles = false
            encrypt.text = text
        }
    }

    fun receiveFiles(uris: List<Uri>) {
        viewModelScope.launch {
            val files = withContext(Dispatchers.IO) { uris.map { picked(it) } }
            val pgp = files.size == 1 && withContext(Dispatchers.Default) {
                try { open(files[0].uri).use { engine.inspect(it) }; true } catch (_: Exception) { false }
            }
            val w = if (pgp) decrypt else encrypt
            page = if (pgp) Page.DECRYPT else Page.ENCRYPT
            w.reset()
            w.useFiles = true
            w.files.clear()
            w.files.addAll(files)
            if (pgp) look()
        }
    }
}
