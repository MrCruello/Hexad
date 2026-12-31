package app.hexad.android

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import app.hexad.core.KeyInfo
import app.hexad.core.KeyStructure
import app.hexad.core.PartType
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date
import java.util.Locale

/* How a key is built, and the dialogs that change its parts. */

private fun day(d: Date): String = DateFormat.getDateInstance(DateFormat.MEDIUM).format(d)
private fun lower(s: String) = s.lowercase(Locale.ROOT)
private fun short(f: String): String = KeyInfo.pretty(f.take(16))

/** A dialog with long content that scrolls. Its window is protected like the activity's own. */
@Composable
private fun Long(title: String, close: () -> Unit, action: (@Composable () -> Unit)? = null, body: @Composable () -> Unit) = AlertDialog(
    onDismissRequest = close,
    properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
    title = { Text(title) },
    text = { Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) { body() } },
    confirmButton = { action?.invoke() ?: TextButton(close) { Text("Close") } },
    dismissButton = action?.let { { TextButton(close) { Text("Close") } } },
)

// ---- structure ---------------------------------------------------------------------------------------------

/** Shows a key of the keyring. With [choice] it was opened from the recipient list. */
@Composable
fun StructureDialog(model: Model, fpr: String, close: () -> Unit, choice: Pair<String, () -> Unit>? = null) {
    var s by remember { mutableStateOf<KeyStructure?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var turn by remember { mutableIntStateOf(0) }
    LaunchedEffect(turn) { error = model.attempt { s = model.ring.inspect(fpr) } }
    Long("Key structure", close, choice?.let { (label, act) -> { Button({ act(); close() }) { Text(label) } } }) {
        error?.let { Note(Tone.BAD, it) }
        s?.let { Structure(model, it, choice != null, false) { turn++ } } ?: if (error == null) LinearProgressIndicator(Modifier.fillMaxWidth()) else Unit
    }
}

/** Shows keys that are not in the keyring yet. */
@Composable
fun OutsideDialog(model: Model, keys: List<KeyStructure>, close: () -> Unit) = Long("Key structure", close) {
    keys.forEachIndexed { i, s ->
        if (i > 0) HorizontalDivider()
        Structure(model, s, false, true) {}
    }
}

@Composable
private fun Structure(model: Model, s: KeyStructure, forMessage: Boolean, outside: Boolean, changed: () -> Unit) {
    val scope = rememberCoroutineScope()
    Heading(s.name())
    s.problems().forEach { Note(if (s.status() == KeyInfo.Status.VALID) Tone.WARN else Tone.BAD, it) }
    Fingerprint(s.fingerprint())
    when {
        s.verified() -> Text("You marked this fingerprint as verified.")
        outside -> Hint("Compare every group with the owner before you trust this key.")
        else -> {
            Hint("Compare every group with the owner, in person or by phone. Then:")
            OutlinedButton({ scope.launch {
                model.attempt { model.ring.setVerified(s.fingerprint(), true) }?.let { model.message = it }
                changed()
            } }) { Text("Mark as verified") }
        }
    }
    Heading("Parts")
    Part(s.parts()[0], "Primary key", forMessage)
    Column(Modifier.padding(start = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        s.names().forEach { n ->
            Box(false) {
                Text("Name", fontWeight = FontWeight.SemiBold)
                Text(n.text())
                Badges {
                    if (n.main()) Badge(Tone.PLAIN, "main")
                    if (n.status() != "VALID") Badge(Tone.BAD, lower(n.status()))
                }
                n.certifications().forEach {
                    Hint("Certified by ${it.name()} (${it.by().take(16)}) on ${day(it.made())}${if (it.exportable()) "" else ", private"}")
                }
            }
        }
        s.parts().drop(1).forEach { Part(it, "Subkey", forMessage) }
    }
    Heading("What the key accepts")
    fun list(l: List<String>) = l.joinToString().ifEmpty { "None listed" }
    Fact("Ciphers", list(s.ciphers()))
    Fact("Modes", list(s.modes()) + if (s.seipdV2()) "" else " (no support for the newer message format)")
    Fact("Hashes", list(s.hashes()))
    Fact("A message gets", s.encryption() ?: "Nobody can encrypt to this key")
    s.notes().forEach { Hint(it) }
}

@Composable
private fun Part(p: KeyStructure.Part, title: String, forMessage: Boolean) = Box(p.used()) {
    Text(title, fontWeight = FontWeight.SemiBold)
    Text("${p.algorithm()}, ${p.size()}")
    Badges {
        Badge(if (p.postQuantum()) Tone.GOOD else Tone.WARN, if (p.postQuantum()) "post-quantum" else "classical")
        if (p.deprecated()) Badge(Tone.BAD, "deprecated")
        if (p.status() != "VALID") Badge(Tone.BAD, lower(p.status()))
        if (p.used()) Badge(Tone.PLAIN, if (forMessage) "used for this message" else "used for messages")
    }
    Text(KeyInfo.pretty(p.fingerprint()), fontFamily = FontFamily.Monospace, fontSize = 13.sp)
    Fact("Purpose", p.purpose())
    Fact("Version", "${p.version()}")
    Fact("Created", day(p.created()))
    Fact("Expires", p.expires()?.let { day(it) } ?: "Never")
    Fact("Why", p.reason())
    Fact("Check", p.check())
}

@Composable
private fun Box(strong: Boolean, content: @Composable () -> Unit) {
    val line = if (strong) BorderStroke(2.dp, MaterialTheme.colorScheme.primary) else BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    Column(Modifier.fillMaxWidth().border(line, RoundedCornerShape(8.dp)).padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) { content() }
}

@Composable
private fun Badges(content: @Composable () -> Unit) =
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) { content() }

@Composable
private fun Badge(tone: Tone, text: String) {
    val (back, ink) = colors(tone)
    Text(text, Modifier.background(back, RoundedCornerShape(10.dp)).padding(horizontal = 8.dp, vertical = 2.dp), color = ink, fontSize = 13.sp)
}

// ---- names and subkeys -------------------------------------------------------------------------------------

private class Job(val title: String, val ok: String, val submit: (CharArray) -> Unit, val body: @Composable () -> Unit)

/** Lists parts of a key; whatever is chosen opens its own form on top. */
@Composable
private fun Manage(model: Model, k: KeyInfo, title: String, hint: String, close: () -> Unit,
                   rows: @Composable (KeyStructure, (Job) -> Unit) -> Unit) {
    var s by remember { mutableStateOf<KeyStructure?>(null) }
    var job by remember { mutableStateOf<Job?>(null) }
    var turn by remember { mutableIntStateOf(0) }
    LaunchedEffect(turn) { model.attempt { s = model.ring.inspect(k.fingerprint()) }?.let { model.message = it } }
    Long(title, close) {
        Hint(hint)
        s?.let { rows(it) { j -> job = j } } ?: LinearProgressIndicator(Modifier.fillMaxWidth())
    }
    job?.let { j ->
        var pass by remember(j) { mutableStateOf("") }
        Form(model, j.title, j.ok, { job = null; turn++ }, { j.submit(pass.toCharArray()) }) {
            j.body()
            if (k.passphraseProtected()) Secret("Passphrase", pass) { pass = it }
        }
    }
}

@Composable
private fun Row(title: String, sub: String, actions: @Composable () -> Unit) {
    Column {
        Text(title)
        if (sub.isNotEmpty()) Hint(sub)
        Actions(actions)
        HorizontalDivider()
    }
}

@Composable
fun NamesDialog(model: Model, k: KeyInfo, close: () -> Unit) =
    Manage(model, k, "Names", "Send your public key to your contacts again after a change.", close) { s, open ->
        val f = k.fingerprint()
        s.names().forEach { n ->
            Row(n.text(), if (n.main()) "Main name" else if (n.status() == "VALID") "" else lower(n.status())) {
                if (n.status() == "VALID") {
                    if (!n.main()) TextButton({ open(Job("Make this the main name", "Change", { model.ring.addName(f, it, n.text(), true) }) { Text(n.text()) }) }) { Text("Make main") }
                    TextButton({ open(Job("Revoke this name", "Revoke", { model.ring.revokeName(f, it, n.text()) }) {
                        Note(Tone.WARN, n.text(), "Others will see that this name no longer belongs to your key.")
                    }) }) { Text("Revoke name") }
                }
            }
        }
        OutlinedButton({
            val name = mutableStateOf("")
            val mail = mutableStateOf("")
            val main = mutableStateOf(false)
            open(Job("Add a name", "Add", { model.ring.addName(f, it, userId(name.value, mail.value), main.value) }) {
                OutlinedTextField(name.value, { name.value = it }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("Name") })
                OutlinedTextField(mail.value, { mail.value = it }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("Email (optional)") })
                Tick("Make it the main name", main.value) { main.value = it }
            })
        }) { Text("Add a name") }
    }

@Composable
fun SubkeysDialog(model: Model, k: KeyInfo, close: () -> Unit) =
    Manage(model, k, "Subkeys", "Subkeys do the daily work of signing and encrypting. Send your public key to your contacts again after a change.",
        close) { s, open ->
        val f = k.fingerprint()
        fun add(old: KeyStructure.Part?) {
            val type = mutableStateOf(PartType.values()[0].let { if (it.allowedIn(k.version())) it else PartType.MLKEM768 })
            val until = mutableStateOf("")
            open(Job(if (old == null) "Add a subkey" else "Replace a subkey", if (old == null) "Add" else "Replace",
                { model.ring.addSubkey(f, it, type.value, date(until.value), old?.fingerprint()) }) {
                if (old != null) Text("The new subkey takes the place of ${old.algorithm()}, ${short(old.fingerprint())}. The old one is revoked but still opens old messages.")
                Column {
                    PartType.values().filter { it.allowedIn(k.version()) }.forEach {
                        Choice(it.label, if (it.signs) "Signs" else "Encrypts", it == type.value) { type.value = it }
                    }
                }
                ExpiryField(until.value) { until.value = it }
            })
        }
        s.parts().drop(1).forEach { p ->
            val id = p.fingerprint()
            Row("${p.algorithm()} (${p.purpose()})", "${short(id)}, ${lower(p.status())}${p.expires()?.let { ", expires ${day(it)}" } ?: ""}") {
                if (p.status() == "VALID") TextButton({ add(p) }) { Text("Replace") }
                if (p.status() != "REVOKED" && p.status() != "INVALID") {
                    TextButton({
                        val until = mutableStateOf(text(p.expires()))
                        open(Job("Change expiry", "Change", { model.ring.setSubkeyExpiry(f, it, id, date(until.value)) }) {
                            ExpiryField(until.value) { until.value = it }
                        })
                    }) { Text("Change expiry") }
                    TextButton({
                        val stolen = mutableStateOf(false)
                        val why = mutableStateOf("")
                        open(Job("Revoke this subkey", "Revoke", { model.ring.revokeSubkey(f, it, id, stolen.value, why.value) }) {
                            Note(Tone.WARN, "This cannot be undone", "Nobody will use this subkey for new messages. It still opens old ones.")
                            Tick("Someone else may have the secret key", stolen.value) { stolen.value = it }
                            OutlinedTextField(why.value, { why.value = it }, Modifier.fillMaxWidth(), label = { Text("Note for others (optional)") })
                        })
                    }) { Text("Revoke subkey") }
                }
            }
        }
        OutlinedButton({ add(null) }) { Text("Add a subkey") }
    }

// ---- certification -----------------------------------------------------------------------------------------

/** Own keys that can vouch for others. */
fun certifiers(model: Model) = model.keys.filter { it.secret() && it.status() == KeyInfo.Status.VALID }

@Composable
fun CertifyDialog(model: Model, k: KeyInfo, close: () -> Unit) {
    val mine = certifiers(model)
    var by by remember { mutableStateOf(mine.first().fingerprint()) }
    var name by remember { mutableStateOf<String?>(null) }
    var pass by remember { mutableStateOf("") }
    var open by remember { mutableStateOf(false) }
    var undo by remember { mutableStateOf(false) }
    Form(model, "Certify this key", "Certify", close, {
        if (undo) model.ring.withdraw(k.fingerprint(), by, pass.toCharArray())
        else model.ring.certify(k.fingerprint(), name, by, pass.toCharArray(), open)
    }) {
        Text("You state with your key that this key belongs to the person it names. Compare the whole fingerprint first:")
        Fingerprint(k.fingerprint())
        if (k.userIds().size > 1 && !undo) Column {
            Choice("All names", null, name == null) { name = null }
            k.userIds().forEach { Choice(it, null, name == it) { name = it } }
        }
        Heading("Certify as")
        Column { mine.forEach { m -> Choice(m.name(), m.shortId(), by == m.fingerprint()) { by = m.fingerprint() } } }
        if (model.key(by)?.passphraseProtected() == true) Secret("Passphrase", pass) { pass = it }
        if (!undo) Tick("Others may see it", open, "Otherwise the statement stays on this device and is not part of the exported key.") { open = it }
        Tick("Withdraw my earlier statement instead", undo) { undo = it }
    }
}

// ---- more options for writing ------------------------------------------------------------------------------

@Composable
fun MoreOptions(model: Model, w: Work, encrypting: Boolean) {
    TextButton({ w.more = !w.more }) { Text(if (w.more) "Fewer options" else "More options") }
    if (!w.more) return
    if (w.signer != null) {
        val others = model.keys.filter { it.canSign() && it.fingerprint() != w.signer }
        if (others.isNotEmpty()) {
            Heading("Also sign with")
            others.forEach { k ->
                val f = k.fingerprint()
                Tick(k.name(), f in w.also, "${k.shortId()}, ${k.signingLabel()}") {
                    if (it) w.also[f] = "" else w.also.remove(f)
                }
                if (f in w.also && k.passphraseProtected()) Secret("Passphrase of ${k.name()}", w.also[f] ?: "") { w.also[f] = it }
            }
        }
        OutlinedTextField(w.signatureExpires, { w.signatureExpires = it }, Modifier.fillMaxWidth(), singleLine = true,
            label = { Text("Signature expires (optional)") }, supportingText = { Text("Year-month-day. After this day the signature no longer counts.") })
    }
    if (!encrypting) {
        Tick("Allow other line endings", model.textSignature, "For text files that mail programs or other systems may convert.") { model.textSignature = it }
        return
    }
    model.morePasswords.forEachIndexed { i, p -> Secret("Password ${i + 2}", p) { model.morePasswords[i] = it } }
    OutlinedButton({ model.morePasswords.add("") }) { Text("Add another password") }
    Tick("Do not say who can open it", model.hideRecipients, "The message no longer names the keys it is for. Recipients with several keys may have to try each.") { model.hideRecipients = it }
    Tick("Hide the exact size", model.hideSize, "Adds a little random data. Only for recipients whose key supports the newer message format.") { model.hideSize = it }
    Tick("Compress", model.compress, "Smaller, if every recipient accepts it. The size then says something about the content.") { model.compress = it }
}
