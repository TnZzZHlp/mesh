package io.mesh.android

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.viewModels
import io.mesh.android.ui.MeshViewModel
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.setValue
import io.mesh.android.ui.MeshApp
import io.mesh.android.ui.theme.MeshTheme
import io.mesh.android.vpn.TunnelStateHolder

class MainActivity : ComponentActivity() {
    companion object {
        const val EXTRA_AUTO_CONNECT = "io.mesh.android.AUTO_CONNECT"
    }

    private val vm by viewModels<MeshViewModel>()
    private var autoConnectTrigger by mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIntent(intent)
        enableEdgeToEdge()
        setContent {
            MeshTheme(themeMode = vm.themeMode) {
                MeshApp(vm, autoConnectTrigger = autoConnectTrigger)
            }
        }
    }

    override fun onStart() {
        super.onStart()
        TunnelStateHolder.setUiForeground(true)
    }

    override fun onStop() {
        TunnelStateHolder.setUiForeground(false)
        super.onStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent?) {
        val uri = intent?.data
        if (intent?.action == Intent.ACTION_VIEW && uri?.scheme == "mesh" && uri.host == "join") {
            vm.joinUri = uri.toString()
            intent.data = null
            return
        }
        if (intent?.getBooleanExtra(EXTRA_AUTO_CONNECT, false) == true) {
            intent.removeExtra(EXTRA_AUTO_CONNECT)
            autoConnectTrigger++
        }
    }
}
