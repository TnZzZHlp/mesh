package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.camera.core.*
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.foundation.Canvas
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.ui.geometry.*
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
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
    Dialog(onDismissRequest = close, properties = DialogProperties(
        usePlatformDefaultWidth = false, decorFitsSystemWindows = false
    )) {
        val context = LocalContext.current
        val owner = LocalLifecycleOwner.current
        val view = remember { PreviewView(context).apply { implementationMode = PreviewView.ImplementationMode.COMPATIBLE } }
        var bound by remember { mutableStateOf<Camera?>(null) }
        var torch by remember { mutableStateOf(false) }
        Box(Modifier.fillMaxSize()) {
            AndroidView({ view }, Modifier.fillMaxSize())
            Canvas(Modifier.fillMaxSize()) {
                val side = minOf(size.width * .74f, size.height * .54f, 360.dp.toPx())
                val frame = Rect(center, side / 2)
                clipRect(frame.left, frame.top, frame.right, frame.bottom, ClipOp.Difference) {
                    drawRect(Color.Black.copy(alpha = .62f))
                }
                drawRect(Color.White.copy(alpha = .55f), frame.topLeft, frame.size, style = Stroke(1.dp.toPx()))
                val length = side * .12f
                val brackets = Path().apply {
                    for (x in listOf(-1, 1)) for (y in listOf(-1, 1)) {
                        val cornerX = center.x + x * side / 2
                        val cornerY = center.y + y * side / 2
                        moveTo(cornerX - x * length, cornerY)
                        lineTo(cornerX, cornerY)
                        lineTo(cornerX, cornerY - y * length)
                    }
                }
                drawPath(brackets, Color.White, style = Stroke(4.dp.toPx(), cap = StrokeCap.Round))
            }
            Text("将入网二维码对准取景框", Modifier.align(Alignment.BottomCenter)
                .safeDrawingPadding().padding(horizontal = 16.dp, vertical = 24.dp),
                color = Color.White, style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center)
            Row(Modifier.safeDrawingPadding().fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween) {
                FilledTonalIconButton(close) { Icon(Icons.Default.Close, "关闭扫码") }
                bound?.takeIf { it.cameraInfo.hasFlashUnit() }?.let { camera ->
                    FilledTonalIconButton({
                        torch = !torch
                        camera.cameraControl.enableTorch(torch)
                    }) {
                        Icon(if (torch) Icons.Default.FlashlightOff else Icons.Default.FlashlightOn,
                            if (torch) "关闭手电筒" else "打开手电筒")
                    }
                }
            }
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
                        bound = camera.bindToLifecycle(owner, lens, preview, analysis)
                    }.onFailure { failure() }
                }, main)
            }.onFailure { failure() }
            onDispose {
                finished.set(true)
                if (torch) bound?.cameraControl?.enableTorch(false)
                analysis.clearAnalyzer()
                provider?.unbind(preview, analysis)
                executor.shutdown()
            }
        }
    }
}
