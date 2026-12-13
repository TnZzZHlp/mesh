package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.camera.core.*
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.*
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

private fun decode(frame: ImageProxy): String? {
    val plane = frame.planes[0]
    val buffer = plane.buffer
    val width = frame.width
    val height = frame.height
    val data = ByteArray(width * height)
    val start = buffer.position()
    for (row in 0 until height) {
        buffer.position(start + row * plane.rowStride)
        buffer.get(data, row * width, width)
    }
    val source = PlanarYUVLuminanceSource(data, width, height, 0, 0, width, height, false)
    return try {
        QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source))).text
    } catch (_: ReaderException) {
        null
    }
}

@Composable
fun Scanner(close: () -> Unit, failure: () -> Unit, result: (String) -> Unit) {
    Dialog(onDismissRequest = close) {
        val context = LocalContext.current
        val owner = LocalLifecycleOwner.current
        val view = remember { PreviewView(context).apply { implementationMode = PreviewView.ImplementationMode.COMPATIBLE } }
        Panel {
            AndroidView({ view }, Modifier.fillMaxWidth().aspectRatio(1f))
            Action("取消扫码", click = close)
        }
        DisposableEffect(owner, view) {
            val main = ContextCompat.getMainExecutor(context)
            val executor = Executors.newSingleThreadExecutor()
            val finished = AtomicBoolean(false)
            val preview = Preview.Builder().build().apply { setSurfaceProvider(view.surfaceProvider) }
            val analysis = ImageAnalysis.Builder()
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
            var provider: ProcessCameraProvider? = null
            analysis.setAnalyzer(executor) { frame ->
                try {
                    if (!finished.get()) decode(frame)?.let { raw ->
                        main.execute { if (finished.compareAndSet(false, true)) result(raw) }
                    }
                } finally {
                    frame.close()
                }
            }
            runCatching {
                val future = ProcessCameraProvider.getInstance(context)
                future.addListener({
                    if (!finished.get()) runCatching {
                        val camera = future.get()
                        provider = camera
                        val back = CameraSelector.DEFAULT_BACK_CAMERA
                        val lens = if (camera.hasCamera(back)) back else CameraSelector.DEFAULT_FRONT_CAMERA
                        camera.bindToLifecycle(owner, lens, preview, analysis)
                    }.onFailure { failure() }
                }, main)
            }.onFailure { failure() }
            onDispose {
                finished.set(true)
                analysis.clearAnalyzer()
                provider?.unbind(preview, analysis)
                executor.shutdown()
            }
        }
    }
}
