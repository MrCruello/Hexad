package app.hexad.android

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.heading
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import app.hexad.core.KeyInfo
import kotlinx.coroutines.launch
import java.io.File
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

@Composable
fun HexadTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    MaterialTheme(
        colorScheme = if (dark) darkColorScheme(
            primary = Color(0xFF7FB2EE), onPrimary = Color(0xFF0D1826), primaryContainer = Color(0xFF254A73),
            onPrimaryContainer = Color(0xFFDCE9F9), secondaryContainer = Color(0xFF254A73),
            onSecondaryContainer = Color(0xFFDCE9F9), background = Color(0xFF10151C), surface = Color(0xFF10151C),
            surfaceContainer = Color(0xFF1A212B),
        ) else lightColorScheme(
            primary = Color(0xFF1D4E89), onPrimary = Color.White, primaryContainer = Color(0xFFD6E4F5),
            onPrimaryContainer = Color(0xFF0D2B4E), secondaryContainer = Color(0xFFD6E4F5),
            onSecondaryContainer = Color(0xFF0D2B4E), background = Color(0xFFF7F9FC), surface = Color(0xFFF7F9FC),
            surfaceContainer = Color(0xFFECF0F5),
        ),
        content = content,
    )
}

fun level(k: KeyInfo) = when {
    k.status() != KeyInfo.Status.VALID -> -1
    k.postQuantum() -> 2
    k.postQuantumEncryption() || k.postQuantumSigning() -> 1
    else -> 0
}

fun safety(k: KeyInfo) = when {
    k.postQuantum() -> "Post-quantum"
    k.postQuantumEncryption() -> "Post-quantum encryption, classical signatures"
    k.postQuantumSigning() -> "Classical encryption, post-quantum signatures"
    else -> "Classical"
} + if (k.deprecated()) ", deprecated" else ""

/** Filled for post-quantum, half for partly, outline for classical, crossed when unusable. Always next to text. */
@Composable
fun Hex(level: Int, modifier: Modifier = Modifier.size(24.dp)) {
    val color = MaterialTheme.colorScheme.primary
    Canvas(modifier) {
        val r = size.minDimension * 0.43f
        val p = Path()
        for (i in 0 until 6) {
            val a = PI / 3 * i - PI / 2
            val x = center.x + r * cos(a).toFloat()
            val y = center.y + r * sin(a).toFloat()
            if (i == 0) p.moveTo(x, y) else p.lineTo(x, y)
        }
        p.close()
        val line = size.minDimension / 13
        if (level == 2) drawPath(p, color)
        if (level == 1) clipRect(right = center.x) { drawPath(p, color) }
        drawPath(p, color, style = Stroke(line, join = StrokeJoin.Round))
        if (level == -1) {
            val a = size.minDimension * 0.35f
            val b = size.minDimension * 0.65f
            drawLine(color, Offset(a, a), Offset(b, b), line, StrokeCap.Round)
            drawLine(color, Offset(b, a), Offset(a, b), line, StrokeCap.Round)
        }
    }
}

@Composable
fun colors(tone: Tone): Pair<Color, Color> {
    val dark = isSystemInDarkTheme()
    return when (tone) {
        Tone.GOOD -> if (dark) Color(0xFF17342A) to Color(0xFF7FD6A5) else Color(0xFFE2F3E9) to Color(0xFF14693F)
        Tone.WARN -> if (dark) Color(0xFF3A2D12) to Color(0xFFF0C46B) else Color(0xFFFDF0D3) to Color(0xFF7A4B00)
        Tone.BAD -> if (dark) Color(0xFF431D20) to Color(0xFFFF9C98) else Color(0xFFFDE6E5) to Color(0xFFA11D24)
        Tone.PLAIN -> MaterialTheme.colorScheme.surfaceContainer to MaterialTheme.colorScheme.onSurface
    }
}

@Composable
fun Note(tone: Tone, title: String, body: String? = null) {
    val (back, ink) = colors(tone)
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).background(back).padding(12.dp)
        .semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite }) {
        Text(title, color = ink, fontWeight = if (body == null) FontWeight.Normal else FontWeight.SemiBold)
        if (body != null) Text(body, color = ink)
    }
}

@Composable
fun Hint(text: String) = Text(text, style = MaterialTheme.typography.bodyMedium,
    color = MaterialTheme.colorScheme.onSurfaceVariant)

@Composable
fun Heading(text: String) = Text(text, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
    modifier = Modifier.semantics { heading() })

@Composable
fun Secret(label: String, value: String, enabled: Boolean = true, onChange: (String) -> Unit) {
    var show by remember { mutableStateOf(false) }
    OutlinedTextField(value, onChange, Modifier.fillMaxWidth(), enabled = enabled, singleLine = true,
        label = { Text(label) },
        visualTransformation = if (show) VisualTransformation.None else PasswordVisualTransformation(),
        // Keyboards do not learn or suggest from password fields.
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
        trailingIcon = { TextButton({ show = !show }) { Text(if (show) "Hide" else "Show") } })
}

@Composable
fun Tick(label: String, on: Boolean, hint: String? = null, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).toggleable(on, role = Role.Checkbox, onValueChange = onChange),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Checkbox(on, null)
        Column { Text(label); if (hint != null) Hint(hint) }
    }
}

@Composable
fun Actions(content: @Composable () -> Unit) =
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) { content() }

fun copy(c: Context, text: String, secret: Boolean) {
    val clip = ClipData.newPlainText("Hexad", text)
    if (secret) clip.description.extras = PersistableBundle().apply {
        // Hides the text in the preview that Android shows after copying.
        putBoolean(if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE else "android.content.extra.IS_SENSITIVE", true)
    }
    c.getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
}

fun share(c: Context, files: List<File>) {
    val uris = files.map { FileProvider.getUriForFile(c, "${c.packageName}.files", it) }
    val i = if (uris.size == 1) Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_STREAM, uris[0])
    else Intent(Intent.ACTION_SEND_MULTIPLE).putParcelableArrayListExtra(Intent.EXTRA_STREAM, ArrayList(uris))
    i.type = "application/octet-stream"
    i.clipData = ClipData.newRawUri("", uris[0]).apply { uris.drop(1).forEach { addItem(ClipData.Item(it)) } }
    i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    c.startActivity(Intent.createChooser(i, null))
}

fun share(c: Context, text: String) =
    c.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text), null))

/** Asks where to save, then runs [write] with the chosen place. */
@Composable
fun SaveButton(model: Model, label: String, name: String, write: suspend (Uri) -> String?) {
    val scope = rememberCoroutineScope()
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) scope.launch { model.message = write(uri) ?: "Saved." }
    }
    OutlinedButton({ pick.launch(name) }) { Text(label) }
}

@Composable
fun Results(model: Model, w: Work) {
    val c = LocalContext.current
    w.busy?.let {
        Text(it, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        LinearProgressIndicator(Modifier.fillMaxWidth())
    }
    w.error?.let { Note(Tone.BAD, it) }
    val o = w.outcome ?: return
    o.note?.let { Note(it.first, it.second) }
    o.signatures?.let { Signatures(it, o.encrypted?.encrypted() == true) }
    o.encrypted?.warnings()?.forEach { Note(Tone.WARN, it) }
    o.encrypted?.let {
        if (it.encrypted()) Hint("Encrypted with ${it.cipher()}. ${if (it.postQuantumEncryption()) "Post-quantum." else "Not post-quantum."}")
    }
    o.text?.let { t ->
        SelectionContainer {
            Text(t, Modifier.fillMaxWidth().heightIn(max = 280.dp)
                .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(8.dp))
                .verticalScroll(rememberScrollState()).padding(12.dp),
                fontFamily = if (o.secretText) FontFamily.Default else FontFamily.Monospace,
                fontSize = if (o.secretText) 16.sp else 12.sp)
        }
        Actions {
            OutlinedButton({ copy(c, t, o.secretText) }) { Text("Copy") }
            if (!o.secretText) OutlinedButton({ share(c, t) }) { Text("Share") }
            SaveButton(model, "Save", o.textName) { model.save(t, it) }
        }
    }
    o.files.forEach { f ->
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(f.name, Modifier.weight(1f))
            SaveButton(model, "Save", f.name) { model.save(f, it) }
        }
    }
    if (o.files.isNotEmpty()) OutlinedButton({ share(c, o.files) }) { Text(if (o.files.size == 1) "Share" else "Share all") }
}

@Composable
fun Fingerprint(f: String) {
    val groups = f.chunked(4)
    Column(Modifier.border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(6.dp))
        .clearAndSetSemantics { contentDescription = "Fingerprint " + groups.joinToString(" ") }) {
        groups.chunked(4).forEach { row ->
            Row {
                row.forEach {
                    Text(it, Modifier.weight(1f).padding(vertical = 6.dp), fontFamily = FontFamily.Monospace,
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                }
                repeat(4 - row.size) { Text("", Modifier.weight(1f)) }
            }
        }
    }
}

/** A form that stays open and shows the reason when [submit] fails. */
@Composable
fun Form(model: Model, title: String, ok: String, onClose: () -> Unit, submit: () -> Unit, body: @Composable () -> Unit) {
    val scope = rememberCoroutineScope()
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { if (!busy) onClose() },
        // Its window must be protected like the activity's own.
        properties = androidx.compose.ui.window.DialogProperties(dismissOnClickOutside = false,
            securePolicy = androidx.compose.ui.window.SecureFlagPolicy.SecureOn),
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(12.dp)) { body() }
                // Outside the scrolling part, so that it is always in view.
                if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                error?.let { Note(Tone.BAD, it) }
            }
        },
        confirmButton = {
            Button({
                busy = true
                error = null
                scope.launch {
                    error = model.attempt(submit)
                    busy = false
                    if (error == null) onClose()
                }
            }, enabled = !busy) { Text(ok) }
        },
        dismissButton = { TextButton(onClose, enabled = !busy) { Text("Cancel") } },
    )
}
