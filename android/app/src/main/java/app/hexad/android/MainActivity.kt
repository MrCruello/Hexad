package app.hexad.android

import android.app.Application
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels

class HexadApp : Application()

class MainActivity : ComponentActivity() {
    private val model: Model by viewModels()

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        // Passphrases, decrypted text and keys can be on any screen, so none of them may be captured.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        if (state == null) receive(intent)
        setContent { HexadTheme { Main(model) } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        receive(intent)
    }

    /** Something shared to the app or opened with it. PGP data goes to Decrypt, everything else to Encrypt. */
    private fun receive(i: Intent) {
        val uris = when (i.action) {
            Intent.ACTION_VIEW -> listOfNotNull(i.data)
            Intent.ACTION_SEND -> listOfNotNull(stream(i))
            Intent.ACTION_SEND_MULTIPLE -> streams(i)
            else -> return
        }.filter { it.scheme == "content" } // A file: address could point at this app's own private files.
            .filter { it.authority != "$packageName.files" }
        val text = i.getStringExtra(Intent.EXTRA_TEXT)
        if (uris.isNotEmpty()) model.receiveFiles(uris) else if (text != null) model.receiveText(text)
    }

    @Suppress("DEPRECATION")
    private fun stream(i: Intent): Uri? =
        if (Build.VERSION.SDK_INT >= 33) i.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        else i.getParcelableExtra(Intent.EXTRA_STREAM)

    @Suppress("DEPRECATION")
    private fun streams(i: Intent): List<Uri> =
        (if (Build.VERSION.SDK_INT >= 33) i.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
        else i.getParcelableArrayListExtra(Intent.EXTRA_STREAM)).orEmpty()
}
