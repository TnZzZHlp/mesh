package io.mesh.android.storage

import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import uniffi.mesh_android_ffi.parseBypassListText

class BypassRuleStore(filesDir: File) {
    private val dir = filesDir.resolve("mesh/bypass_cache")
    private fun file(id: String): File {
        require(id.matches(Regex("[A-Za-z0-9_-]{1,128}")))
        return dir.resolve("$id.txt")
    }

    fun loadCachedCidrs(sources: List<BypassRuleSource>) = sources.filter { it.enabled }.flatMap {
        file(it.id).takeIf(File::isFile)?.readLines().orEmpty()
    }

    internal fun writeCache(id: String, cidrs: List<String>) {
        val target = file(id)
        dir.mkdirs()
        val tmp = File.createTempFile("rules", ".tmp", dir)
        try {
            tmp.writeText(cidrs.joinToString("\n"))
            Files.move(tmp.toPath(), target.toPath(), ATOMIC_MOVE)
        } finally { tmp.delete() }
    }

    private fun download(raw: String): String {
        var url = URL(raw)
        repeat(6) {
            require(url.protocol in setOf("http", "https")) { "仅支持 HTTP 或 HTTPS" }
            val connection = url.openConnection() as HttpURLConnection
            try {
                connection.instanceFollowRedirects = false
                connection.connectTimeout = 15000
                connection.readTimeout = 15000
                connection.setRequestProperty("User-Agent", "mesh-android/0.1")
                val code = connection.responseCode
                if (code in listOf(301, 302, 307, 308)) {
                    val nextUrl = URL(url, checkNotNull(connection.getHeaderField("Location")))
                    require(!(url.protocol == "https" && nextUrl.protocol != "https")) {
                        "拒绝从 HTTPS 降级重定向到 ${nextUrl.protocol}"
                    }
                    url = nextUrl
                } else {
                    check(code == 200) { "HTTP $code" }
                    val output = java.io.ByteArrayOutputStream()
                    connection.inputStream.use { stream ->
                        val buffer = ByteArray(8192)
                        while (true) {
                            val n = stream.read(buffer)
                            if (n < 0) break
                            require(output.size() + n <= 8388608) { "规则集超过 8 MiB" }
                            output.write(buffer, 0, n)
                        }
                    }
                    return output.toString("UTF-8")
                }
            } finally { connection.disconnect() }
        }
        error("重定向次数过多")
    }

    fun fetchAndCache(source: BypassRuleSource): BypassRuleSource = try {
        val result = parseBypassListText(download(source.url))
        require(result.cidrs.isNotEmpty()) { "没有有效 IP 规则" }
        writeCache(source.id, result.cidrs)
        source.copy(lastUpdatedEpochSec = System.currentTimeMillis() / 1000, entryCount = result.ipv4Count.toInt(),
            ipv6Count = result.ipv6Count.toInt(), skippedV6Count = result.ipv6Skipped.toInt(), lastError = null)
    } catch (e: Exception) {
        source.copy(lastError = e.message ?: e.javaClass.simpleName)
    }

    fun deleteCache(sourceId: String) { file(sourceId).delete() }
    fun pruneUnused(validIds: Set<String>) {
        dir.listFiles()?.filter { it.extension == "txt" && it.nameWithoutExtension !in validIds }?.forEach { it.delete() }
    }
}
