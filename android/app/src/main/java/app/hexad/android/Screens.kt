package app.hexad.android

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.hexad.core.HexadException
import app.hexad.core.KeyInfo
import app.hexad.core.KeyProfile
import app.hexad.core.KeyStructure
import app.hexad.core.MessageInfo
import app.hexad.core.SignatureResult
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeParseException
import java.util.Date

@Composable
fun Main(model: Model) {
    val snack = remember { SnackbarHostState() }
    LaunchedEffect(model.message) {
        model.message?.let { snack.showSnackbar(it); model.message = null }
    }
    Scaffold(
        bottomBar = {
            NavigationBar {
                Page.entries.forEach { p ->
                    NavigationBarItem(model.page == p, {
                        if (model.page == p) model.selected = null
                        model.page = p
                    }, icon = { Icon(painterResource(p.icon), null) }, label = { Text(p.label) })
                }
            }
        },
        snackbarHost = { SnackbarHost(snack) },
    ) { pad ->
        Column(Modifier.padding(pad).imePadding().fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally) {
            when (model.page) {
                Page.ENCRYPT -> EncryptPage(model)
                Page.DECRYPT -> DecryptPage(model)
                Page.SIGN -> SignPage(model)
                Page.KEYS -> model.key(model.selected)?.let { KeyPage(model, it) } ?: KeysPage(model)
            }
        }
    }
}

@Composable
private fun Sheet(title: String, key: Any, content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.widthIn(max = 640.dp).fillMaxSize().verticalScroll(remember(key) { androidx.compose.foundation.ScrollState(0) })
        .padding(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Text(title, style = MaterialTheme.typography.headlineMedium, modifier = Modifier.semantics { heading() })
        content()
    }
}

/** Text field or file list, switched by two segments. */
@Composable
private fun Source(model: Model, w: Work, label: String, many: Boolean, changed: () -> Unit = {}) {
    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
        SegmentedButton(!w.useFiles, { w.useFiles = false; changed() }, SegmentedButtonDefaults.itemShape(0, 2)) { Text("Text") }
        SegmentedButton(w.useFiles, { w.useFiles = true; changed() }, SegmentedButtonDefaults.itemShape(1, 2)) {
            Text(if (many) "Files" else "File")
        }
    }
    if (!w.useFiles) {
        OutlinedTextField(w.text, { w.text = it; changed() }, Modifier.fillMaxWidth(), label = { Text(label) },
            minLines = 5, maxLines = 10)
        return
    }
    fun add(uris: List<android.net.Uri>) {
        if (uris.isEmpty()) return
        if (!many) w.files.clear()
        w.files.addAll(uris.map { model.picked(it) })
        changed()
    }
    if (many) {
        val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { add(it) }
        OutlinedButton({ pick.launch(arrayOf("*/*")) }) { Text("Choose files") }
    } else {
        val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { add(listOfNotNull(it)) }
        OutlinedButton({ pick.launch(arrayOf("*/*")) }) { Text("Choose a file") }
    }
    w.files.toList().forEach { f ->
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(f.name, Modifier.weight(1f))
            TextButton({ w.files.remove(f); changed() }) { Text("Remove") }
        }
    }
}

@Composable
private fun SignerChoice(model: Model, w: Work, optional: Boolean) {
    val mine = model.keys.filter { it.canSign() }
    LaunchedEffect(mine.map { it.fingerprint() }) {
        if (mine.none { it.fingerprint() == w.signer }) w.signer = if (optional) null else mine.firstOrNull()?.fingerprint()
    }
    Heading("Sign as")
    if (mine.isEmpty()) {
        Hint("You need a key of your own to sign.")
        if (!optional) OutlinedButton({ model.page = Page.KEYS }) { Text("Go to keys") }
        return
    }
    Column {
        if (optional) Choice("Do not sign", null, w.signer == null) { w.signer = null }
        mine.forEach { k ->
            Choice(k.name(), "${k.shortId()}, ${k.signingLabel()}",
                w.signer == k.fingerprint()) { w.signer = k.fingerprint() }
        }
    }
    model.key(w.signer)?.signingWarning()?.let { Note(Tone.WARN, "Deprecated", it) }
    if (model.key(w.signer)?.passphraseProtected() == true) {
        Secret("Passphrase of the signing key", w.signerPass) { w.signerPass = it }
    }
}

@Composable
fun Choice(label: String, hint: String?, on: Boolean, pick: () -> Unit) {
    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).selectable(on, role = Role.RadioButton, onClick = pick),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        RadioButton(on, null)
        Column { Text(label); if (hint != null) Hint(hint) }
    }
}

@Composable
fun EncryptPage(model: Model) = Sheet("Encrypt", Page.ENCRYPT) {
    val w = model.encrypt
    Source(model, w, "Text to encrypt", true)
    Heading("Who can open it")
    val usable = model.keys.filter { it.canEncrypt() }
    if (usable.isEmpty()) {
        Hint("There are no keys to encrypt to yet. Create your own or import someone else's.")
        OutlinedButton({ model.page = Page.KEYS }) { Text("Go to keys") }
    }
    var filter by remember { mutableStateOf("") }
    var look by remember { mutableStateOf<String?>(null) }
    if (usable.size > 6) OutlinedTextField(filter, { filter = it }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("Find a key") })
    Column {
        usable.forEach { k ->
            val on = k.fingerprint() in model.recipients
            val words = k.userIds().joinToString(" ") + k.fingerprint()
            if (on || words.contains(filter, ignoreCase = true)) Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Tick(k.name(), on, "${k.shortId()}, ${k.encryptionLabel()}" +
                        if (k.verified()) "" else ", fingerprint not verified") {
                        if (it) model.recipients.add(k.fingerprint()) else model.recipients.remove(k.fingerprint())
                    }
                }
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Hex(if (k.postQuantumEncryption()) 2 else 0)
                    TextButton({ look = k.fingerprint() }, Modifier.semantics { contentDescription = "Structure of ${k.name()}" }) { Text("Structure") }
                }
            }
        }
    }
    look?.let { f ->
        val on = f in model.recipients
        StructureDialog(model, f, { look = null }, (if (on) "Remove as recipient" else "Add as recipient") to {
            if (on) model.recipients.remove(f) else model.recipients.add(f)
        })
    }
    Secret("Password (optional)", model.password) { model.password = it }
    Hint("Also lets anyone with this password open it.")
    if (model.recipients.isNotEmpty() || model.password.isNotEmpty()) {
        val s = try { model.engine.assess(model.recipients.toList(), model.password.isNotEmpty()) } catch (_: HexadException) { null }
        when {
            s == null -> {}
            s.postQuantum() -> Note(Tone.GOOD, "Post-quantum", "Every recipient key resists attack by a quantum computer.")
            s.weakRecipients().isNotEmpty() -> Note(Tone.WARN, "Not post-quantum",
                "These recipients have classical keys: ${s.weakRecipients().joinToString()}.")
            else -> Note(Tone.PLAIN, "Password added", "Anyone who knows or guesses the password can open this, so its strength matters.")
        }
        s?.warning()?.let { Note(Tone.WARN, "Deprecated", it) }
    }
    SignerChoice(model, w, true)
    if (w.useFiles) Tick("Save files as text", model.armor, "Larger, but survives being pasted into a message.") { model.armor = it }
    MoreOptions(model, w, true)
    Button(model::encrypt, Modifier.fillMaxWidth(), enabled = w.busy == null) { Text("Encrypt") }
    Results(model, w)
}

@Composable
fun SignPage(model: Model) = Sheet("Sign", Page.SIGN) {
    val w = model.sign
    Source(model, w, "Text to sign", true)
    SignerChoice(model, w, false)
    Hint("Text stays readable, with the signature underneath. For files you get a separate .sig file. Signing does not hide anything.")
    if (w.signer != null) MoreOptions(model, w, false)
    Button(model::sign, Modifier.fillMaxWidth(), enabled = w.busy == null) { Text("Sign") }
    Results(model, w)
}

@Composable
fun DecryptPage(model: Model) = Sheet("Decrypt or verify", Page.DECRYPT) {
    val w = model.decrypt
    Source(model, w, "Encrypted or signed message", false, model::look)
    val i = model.info
    when (i?.type()) {
        MessageInfo.Type.ENCRYPTED -> {
            val locked = i.usableKeys().filter { it.passphraseProtected() }
            if (locked.isNotEmpty()) Secret("Passphrase of ${locked.joinToString(" or ") { it.name() }}", model.keyPass) { model.keyPass = it }
            if (i.passwordAccepted()) Secret(if (i.usableKeys().isEmpty()) "Message password" else "Or the message password",
                model.messagePassword) { model.messagePassword = it }
            if (i.usableKeys().isEmpty() && !i.passwordAccepted()) Note(Tone.BAD, "You cannot open this message",
                "None of your secret keys match. It was encrypted to: ${i.recipients().joinToString()}.")
        }
        MessageInfo.Type.DETACHED_SIGNATURE -> {
            val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { if (it != null) model.original = model.picked(it) }
            Note(Tone.PLAIN, "This is a separate signature", model.original?.let { "It will be checked against ${it.name}." }
                ?: "Choose the file it belongs to.")
            OutlinedButton({ pick.launch(arrayOf("*/*")) }) { Text("Choose the signed file") }
        }
        else -> {}
    }
    Button(model::read, Modifier.fillMaxWidth(), enabled = w.busy == null) {
        Text(when (i?.type()) {
            null -> "Decrypt or verify"
            MessageInfo.Type.ENCRYPTED -> "Decrypt"
            MessageInfo.Type.KEY -> "Import this key"
            else -> "Verify"
        })
    }
    Results(model, w)
}

@Composable
fun Signatures(l: List<SignatureResult>, encrypted: Boolean) {
    if (l.isEmpty()) Note(Tone.PLAIN, "Not signed", if (encrypted) "Anyone who has your public key or the password could have written this."
        else "Nothing shows who wrote this.")
    l.forEach { s ->
        val tone = when (s.status()) {
            SignatureResult.Status.VALID_VERIFIED -> if (s.deprecated()) Tone.WARN else Tone.GOOD
            SignatureResult.Status.VALID_UNVERIFIED, SignatureResult.Status.UNKNOWN_KEY -> Tone.WARN
            else -> Tone.BAD
        }
        val parts = listOfNotNull(s.signerName(), s.algorithm()?.let { it + if (s.postQuantum()) ", post-quantum" else "" },
            s.created()?.let { DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(it) })
        Note(tone, s.status().message, parts.joinToString("; ") + (s.detail()?.let { ". $it" } ?: ""))
    }
}

// ---- keys --------------------------------------------------------------------------------------------------

@Composable
fun KeysPage(model: Model) = Sheet("Keys", Page.KEYS) {
    var dialog by remember { mutableStateOf("") }
    Actions {
        Button({ dialog = "new" }) { Text("New key") }
        OutlinedButton({ dialog = "import" }) { Text("Import") }
        if (model.keys.isNotEmpty()) SaveButton(model, "Back up all", "hexad-backup-${LocalDate.now()}.asc") { uri ->
            var text = ""
            model.attempt { text = model.ring.backup() } ?: model.save(text, uri)
        }
    }
    if (model.keys.isEmpty()) {
        Heading("No keys yet")
        Text("Create a key so that others can write to you, then import the public keys of the people you want to write to.")
    } else {
        Hint("Android does not back up these keys. Save a backup somewhere safe.")
        if (model.keys.any { it.secret() && !it.passphraseProtected() }) Note(Tone.WARN,
            "At least one secret key has no passphrase. Anyone who gets a backup file can use it.")
    }
    listOf("Your keys" to model.keys.filter { it.secret() }, "Other people's keys" to model.keys.filter { !it.secret() }).forEach { (title, ks) ->
        if (ks.isNotEmpty()) Column {
            Heading(title)
            ks.forEach { k ->
                Row(Modifier.fillMaxWidth().clickable { model.selected = k.fingerprint() }.padding(vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Hex(level(k))
                    Column {
                        Text(k.name(), fontWeight = FontWeight.Medium)
                        Hint("${k.shortId()}, " + (state(k) ?: if (k.verified()) "verified" else "not verified") + if (k.deprecated()) ", deprecated" else "")
                    }
                }
                HorizontalDivider()
            }
        }
    }
    when (dialog) {
        "new" -> NewKey(model) { dialog = "" }
        "import" -> ImportKeys(model) { dialog = "" }
    }
}

private fun state(k: KeyInfo) = when (k.status()) {
    KeyInfo.Status.VALID, null -> null
    KeyInfo.Status.EXPIRED -> "expired"
    KeyInfo.Status.REVOKED -> "revoked"
    KeyInfo.Status.INVALID -> "not usable"
}

private fun bad(text: String): Nothing = throw HexadException(HexadException.Kind.INVALID_INPUT, text)

/** What to put into a date field for [d]. */
fun text(d: Date?): String = d?.toInstant()?.atZone(ZoneId.systemDefault())?.toLocalDate()?.toString() ?: ""

fun userId(name: String, mail: String): String {
    val n = name.replace(Regex("[<>]"), "").trim()
    val m = mail.replace(Regex("[<>]"), "").trim()
    if (n.isEmpty()) bad("Enter a name for the key.")
    return if (m.isEmpty()) n else "$n <$m>"
}

fun date(s: String): Date? = if (s.isBlank()) null else try {
    Date.from(LocalDate.parse(s.trim()).plusDays(1).atStartOfDay(ZoneId.systemDefault()).minusSeconds(1).toInstant())
} catch (_: DateTimeParseException) {
    bad("Write the expiry date as year-month-day, for example ${LocalDate.now().plusYears(2)}.")
}

private class NewPass {
    var a by mutableStateOf("")
    var b by mutableStateOf("")
    var none by mutableStateOf(false)
    fun get(): CharArray? = when {
        none -> null
        a.isEmpty() -> bad("Enter a passphrase, or tick \"Use no passphrase\".")
        a != b -> bad("The two passphrases are different.")
        else -> a.toCharArray()
    }
}

@Composable
private fun NewPassFields(p: NewPass, label: String) {
    Secret(label, p.a, !p.none) { p.a = it }
    Hint("Several random words work well. It cannot be reset if you forget it.")
    Secret("Repeat it", p.b, !p.none) { p.b = it }
    Tick("Use no passphrase", p.none, "Anyone who gets a copy of the key could then use it.") { p.none = it }
}

@Composable
fun ExpiryField(value: String, onChange: (String) -> Unit) =
    OutlinedTextField(value, onChange, Modifier.fillMaxWidth(), singleLine = true, label = { Text("Expiry date (optional)") },
        placeholder = { Text("${LocalDate.now().plusYears(2)}") }, supportingText = { Text("Leave empty for no expiry.") })

@Composable
private fun NewKey(model: Model, close: () -> Unit) {
    var name by remember { mutableStateOf("") }
    var mail by remember { mutableStateOf("") }
    var type by remember { mutableStateOf(KeyProfile.DEFAULT) }
    var all by remember { mutableStateOf(false) }
    var until by remember { mutableStateOf("") }
    val pass = remember { NewPass() }
    Form(model, "New key", "Create key", close, {
        val k = model.ring.generate(type, userId(name, mail), pass.get(), date(until))
        model.selected = k.fingerprint()
    }) {
        OutlinedTextField(name, { name = it }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("Name") })
        OutlinedTextField(mail, { mail = it }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("Email (optional)") })
        NewPassFields(pass, "Passphrase")
        ExpiryField(until) { until = it }
        Heading("Type")
        if (all) Column { KeyProfile.entries.forEach {
            Choice(it.label, it.description, it == type) { type = it }
            if (it == type && (it == KeyProfile.MAX || it == KeyProfile.SLHDSA256S))
                Note(Tone.WARN, "Slow on phones", "Creating or changing this key can take minutes. Keep Hexad open until it is done. You can also create it on a computer and import a backup here.")
        } }
        else {
            Text(type.label)
            Hint(type.description)
            TextButton({ all = true }) { Text("Choose another type") }
        }
    }
}

@Composable
private fun ImportKeys(model: Model, close: () -> Unit) {
    var text by remember { mutableStateOf("") }
    val files = remember { mutableStateListOf<Picked>() }
    var seen by remember { mutableStateOf(emptyList<KeyStructure>()) }
    var problem by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { l -> files.addAll(l.map { model.picked(it) }) }
    Form(model, "Import keys", "Import", close, {
        if (text.isBlank() && files.isEmpty()) bad("Paste a key or choose a file.")
        val got = ArrayList<KeyInfo>()
        if (text.isNotBlank()) got.addAll(model.ring.importKeys(text.toByteArray().inputStream()))
        files.forEach { f -> model.open(f.uri).use { got.addAll(model.ring.importKeys(it)) } }
        model.message = if (got.size == 1) "Imported ${got[0].name()}." else "Imported ${got.size} keys."
    }) {
        Hint("Public keys, secret keys, revocation certificates and Hexad backups all work.")
        OutlinedTextField(text, { text = it }, Modifier.fillMaxWidth(), label = { Text("Key text") }, minLines = 3, maxLines = 6)
        OutlinedButton({ pick.launch(arrayOf("*/*")) }) { Text("Choose files") }
        files.forEach { Text(it.name) }
        TextButton({ scope.launch {
            model.attempt {
                if (text.isBlank() && files.isEmpty()) bad("Paste a key or choose a file.")
                val got = ArrayList<KeyStructure>()
                if (text.isNotBlank()) got.addAll(model.ring.inspect(text.toByteArray().inputStream()))
                files.forEach { f -> model.open(f.uri).use { got.addAll(model.ring.inspect(it)) } }
                seen = got
            }.let { problem = it }
        } }) { Text("Check the structure first") }
        problem?.let { Note(Tone.BAD, it) }
    }
    if (seen.isNotEmpty()) OutsideDialog(model, seen) { seen = emptyList() }
}

@Composable
fun KeyPage(model: Model, k: KeyInfo) = Sheet(k.name(), k.fingerprint()) {
    val c = LocalContext.current
    val scope = rememberCoroutineScope()
    var dialog by remember(k.fingerprint()) { mutableStateOf("") }
    BackHandler { model.selected = null }
    TextButton({ model.selected = null }) { Text("All keys") }
    when (k.status()) {
        KeyInfo.Status.REVOKED -> Note(Tone.BAD, "Revoked", "This key was withdrawn by its owner. Do not use it for new messages.")
        KeyInfo.Status.EXPIRED -> Note(Tone.BAD, "Expired", "This key is past its expiry date.")
        KeyInfo.Status.INVALID -> Note(Tone.BAD, "Not usable", "This key has no usable self-signature.")
        else -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Hex(level(k)); Text(safety(k))
        }
    }
    k.deprecation()?.let { Note(Tone.WARN, "Deprecated", it) }
    Heading("Fingerprint")
    Fingerprint(k.fingerprint())
    fun verified(on: Boolean) { scope.launch { model.attempt { model.ring.setVerified(k.fingerprint(), on) }?.let { model.message = it } } }
    if (k.verified()) {
        Text("You marked this fingerprint as verified.")
        if (!k.secret()) OutlinedButton({ verified(false) }) { Text("Undo") }
    } else {
        Hint("Compare every group with the owner, in person or by phone. Then:")
        OutlinedButton({ verified(true) }) { Text("Mark as verified") }
    }
    val df = DateFormat.getDateInstance(DateFormat.MEDIUM)
    val on = k.status() == KeyInfo.Status.VALID
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Fact("Type", "OpenPGP v${k.version()}, ${k.algorithm()}")
        k.subkeys().forEach { s ->
            val use = listOfNotNull("encrypts".takeIf { on && s.usable() && s.encrypts() }, "signs".takeIf { on && s.usable() && s.signs() })
            Fact("Subkey", "${s.algorithm()} (${use.joinToString().ifEmpty { "not in use" }})")
        }
        Fact("Created", df.format(k.created()))
        Fact("Expires", k.expires()?.let { df.format(it) } ?: "Never")
        if (k.secret()) Fact("Secret key", if (k.passphraseProtected()) "Yes, locked with a passphrase" else "Yes, WITHOUT a passphrase")
        k.userIds().drop(1).forEach { Fact("Also", it) }
    }
    val file = (k.name().split('<', '@')[0].trim().replace(Regex("[^\\p{L}\\p{N}]+"), "-").ifEmpty { "key" }) + "-" + k.fingerprint().take(8)
    fun public(use: (String) -> Unit) { scope.launch {
        var text = ""
        model.attempt { text = model.ring.exportPublic(k.fingerprint()) }?.let { model.message = it } ?: use(text)
    } }
    Actions {
        Button({ public { share(c, it) } }) { Text("Share public key") }
        OutlinedButton({ public { copy(c, it, false) } }) { Text("Copy public key") }
        SaveButton(model, "Save public key", "$file-public.asc") { uri ->
            var text = ""
            model.attempt { text = model.ring.exportPublic(k.fingerprint()) } ?: model.save(text, uri)
        }
        if (k.secret()) {
            SaveButton(model, "Save secret key", "$file-SECRET.asc") { uri ->
                var text = ""
                model.attempt { text = model.ring.exportSecret(k.fingerprint()) } ?: model.save(text, uri)
            }
            OutlinedButton({ dialog = "pass" }) { Text("Change passphrase") }
            if (k.status() != KeyInfo.Status.REVOKED) {
                OutlinedButton({ dialog = "expiry" }) { Text("Change expiry") }
                OutlinedButton({ dialog = "names" }) { Text("Names") }
                OutlinedButton({ dialog = "subkeys" }) { Text("Subkeys") }
                OutlinedButton({ dialog = "certificate" }) { Text("Revocation certificate") }
                OutlinedButton({ dialog = "revoke" }) { Text("Revoke") }
            }
        }
        OutlinedButton({ dialog = "structure" }) { Text("Structure") }
        if (!k.secret() && on && certifiers(model).isNotEmpty()) OutlinedButton({ dialog = "certify" }) { Text("Certify") }
        OutlinedButton({ dialog = "delete" }) { Text("Delete") }
    }
    var certificate by remember { mutableStateOf<String?>(null) }
    val saveCertificate = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val t = certificate
        if (uri != null && t != null) scope.launch { model.message = model.save(t, uri) ?: "Saved." }
        certificate = null
    }
    LaunchedEffect(certificate) { if (certificate != null) saveCertificate.launch("$file-REVOCATION.asc") }
    when (dialog) {
        "structure" -> StructureDialog(model, k.fingerprint(), { dialog = "" })
        "names" -> NamesDialog(model, k) { dialog = "" }
        "subkeys" -> SubkeysDialog(model, k) { dialog = "" }
        "certify" -> CertifyDialog(model, k) { dialog = "" }
        "certificate" -> {
            var pass by remember { mutableStateOf("") }
            Form(model, "Revocation certificate", "Save", { dialog = "" }, {
                certificate = model.ring.revocationCertificate(k.fingerprint(), pass.toCharArray())
            }) {
                Text("With this file you can withdraw your key even if you lose it or forget the passphrase: import the file, then send the revoked key to your contacts.")
                Note(Tone.WARN, "Keep it apart from the key", "Anyone who gets it can withdraw your key.")
                if (k.passphraseProtected()) Secret("Passphrase", pass) { pass = it }
            }
        }
        "pass" -> {
            var old by remember { mutableStateOf("") }
            val next = remember { NewPass() }
            Form(model, "Change passphrase", "Change", { dialog = "" }, {
                model.ring.changePassphrase(k.fingerprint(), old.toCharArray(), next.get())
            }) {
                if (k.passphraseProtected()) Secret("Current passphrase", old) { old = it }
                NewPassFields(next, "New passphrase")
            }
        }
        "expiry" -> {
            var pass by remember { mutableStateOf("") }
            var until by remember { mutableStateOf(text(k.expires())) }
            Form(model, "Change expiry", "Change", { dialog = "" }, {
                model.ring.setExpiry(k.fingerprint(), pass.toCharArray(), date(until))
            }) {
                ExpiryField(until) { until = it }
                if (k.passphraseProtected()) Secret("Passphrase", pass) { pass = it }
                Hint("Send your public key to your contacts again afterwards.")
            }
        }
        "revoke" -> {
            var pass by remember { mutableStateOf("") }
            var stolen by remember { mutableStateOf(false) }
            var why by remember { mutableStateOf("") }
            Form(model, "Revoke this key", "Revoke", { dialog = "" }, {
                model.ring.revoke(k.fingerprint(), pass.toCharArray(), stolen, why)
            }) {
                Note(Tone.WARN, "This cannot be undone", "Nobody will be able to encrypt to this key. You can still open old messages. Send the revoked public key to your contacts afterwards.")
                Tick("Someone else may have the secret key", stolen) { stolen = it }
                OutlinedTextField(why, { why = it }, Modifier.fillMaxWidth(), label = { Text("Note for others (optional)") })
                if (k.passphraseProtected()) Secret("Passphrase", pass) { pass = it }
            }
        }
        "delete" -> Form(model, "Delete this key?", "Delete", { dialog = "" }, { model.ring.delete(k.fingerprint()) }) {
            Text(k.name())
            Text(if (k.secret()) "Without a backup, messages encrypted to this key can never be opened again." else "You can import it again later.")
        }
    }
}

@Composable
fun Fact(a: String, b: String) = Row {
    Text(a, Modifier.widthIn(min = 100.dp), color = MaterialTheme.colorScheme.onSurfaceVariant)
    Text(b, Modifier.weight(1f))
}
