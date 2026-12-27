package io.mesh.android.ui

import io.mesh.android.storage.Profile
import io.mesh.android.storage.SplitTunnelMode
import kotlinx.serialization.json.*
import java.net.InetAddress
import java.net.URLDecoder
import java.security.MessageDigest

private const val alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
private const val joinPrefix = "mesh://join?"
const val selfPackage = "io.mesh.android"

private fun networkId(input: String): String {
    val value = input.trim()
    require(value.startsWith("mesh1-") || value.startsWith("MESH1-")) { "请输入 NetworkId 或入网 URI" }
    val digits = value.drop(6).filterNot { it == '-' || it.isWhitespace() }
        .uppercase().replace('O', '0').replace('I', '1').replace('L', '1')
    require(digits.length == 136 && digits.all { it in alphabet }) { "NetworkId 长度或字符错误" }
    val bytes = ByteArray(85)
    digits.forEachIndexed { index, digit ->
        val code = alphabet.indexOf(digit)
        repeat(5) { bit ->
            val pos = index * 5 + bit
            bytes[pos / 8] = (bytes[pos / 8].toInt() * 2 + ((code shr (4 - bit)) and 1)).toByte()
        }
    }
    val hash = MessageDigest.getInstance("SHA-256")
    hash.update("mesh-netid-checksum-v1".toByteArray())
    hash.update(bytes, 0, 81)
    require(bytes[0].toInt() == 1 && hash.digest().take(4) == bytes.takeLast(4)) { "NetworkId 版本或校验和错误" }
    return "mesh1-" + digits.chunked(8).joinToString("-")
}

private fun literal(ip: String): InetAddress? {
    if (':' in ip) {
        if (!ip.matches(Regex("[0-9a-fA-F:.]+"))) return null
    } else {
        val parts = ip.split('.')
        if (parts.size != 4 || parts.any { it.toIntOrNull() !in 0..255 || it.toInt().toString() != it }) return null
    }
    return runCatching { InetAddress.getByName(ip) }.getOrNull()
}

fun splitEntries(input: String) = input.split(',', '，', '\n', '\r')
    .map { it.trim() }.filter { it.isNotEmpty() }.distinct()

private fun cidrKey(value: String): Pair<Int, List<Byte>>? {
    val host = value.substringBefore('/')
    val length = value.substringAfter('/', "")
    if (host.length > 45 || length.length !in 1..3 || length.any { it !in '0'..'9' }) return null
    val prefix = length.toInt()
    val address = literal(host)?.address ?: return null
    val bytes = if (':' in host && address.size == 4) {
        ByteArray(10) + byteArrayOf(-1, -1) + address
    } else address
    if (prefix > bytes.size * 8) return null
    return prefix to bytes.mapIndexed { index, byte ->
        val bits = (prefix - index * 8).coerceIn(0, 8)
        (byte.toInt() and (0xff shl (8 - bits))).toByte()
    }
}

fun excludedCidrError(input: String, existing: List<String>): String? {
    val entries = splitEntries(input)
    if (entries.isEmpty()) return "请输入排除路径网段"
    val networks = entries.map { cidrKey(it) ?: return "请输入有效的 IPv4 或 IPv6 网段（CIDR）" }
    val saved = existing.mapNotNull(::cidrKey).toSet()
    return if (networks.all { it in saved }) "网段已添加" else null
}

fun validDns(ip: String) = literal(ip)?.run {
    !isAnyLocalAddress && !isMulticastAddress && hostAddress != "169.254.203.53"
} == true

private fun endpoint(input: String): String {
    val address = input.removePrefix("mesh://").removePrefix("https://").removePrefix("http://").substringBefore('/')
    val host = address.substringBeforeLast(':')
    val port = address.substringAfterLast(':')
    require(':' in address && port.matches(Regex("[0-9]{1,5}")) && port.toInt() in 1..65535 &&
        (if (':' in host) host.startsWith('[') && host.endsWith(']') else '[' !in host) &&
        literal(host.removeSurrounding("[", "]")) != null) { "Bootstrap 格式应为 IP:端口 或 [IPv6]:端口" }
    return address
}

data class Invite(val id: String, val bootstrap: String?) {
    val uri get() = bootstrap?.let { "${joinPrefix}network_id=$id&bootstrap=$it" } ?: id
}

fun parseInvite(input: String, address: String = ""): Invite {
    val raw = input.trim()
    var id: String? = null
    var bootstrap: String? = null
    if (raw.startsWith(joinPrefix)) {
        for (pair in raw.drop(joinPrefix.length).split('&')) {
            val value = URLDecoder.decode(pair.substringAfter('=', ""), "UTF-8")
            when (URLDecoder.decode(pair.substringBefore('='), "UTF-8")) {
                "network_id", "networkId", "network", "id" -> {
                    require(id == null) { "NetworkId 重复" }
                    id = value
                }
                "bootstrap", "bootstrap_addr" -> {
                    require(bootstrap == null) { "Bootstrap 重复" }
                    bootstrap = endpoint(value)
                }
            }
        }
    } else id = raw
    if (address.isNotBlank()) {
        require(bootstrap == null) { "URI 已包含 Bootstrap" }
        bootstrap = endpoint(address.trim())
    }
    return Invite(networkId(id.orEmpty()), bootstrap)
}

fun validateManifest(data: String): String {
    val obj = Json.parseToJsonElement(data).jsonObject
    for ((name, size) in mapOf("root_pubkey" to 32, "signature" to 64, "payload_cbor" to null)) {
        val values = obj[name]?.jsonArray
        require(!values.isNullOrEmpty() && (size == null || values.size == size) &&
            values.all { !it.jsonPrimitive.isString && it.jsonPrimitive.intOrNull in 0..255 }) {
            "清单字段无效：$name"
        }
    }
    return data
}

data class InstalledApp(val label: String, val pkg: String, val system: Boolean = false)

fun filterApps(apps: List<InstalledApp>, query: String, hideSystem: Boolean = false) = apps.filter {
    (!hideSystem || !it.system) && it.pkg != selfPackage && (it.label.contains(query, true) || it.pkg.contains(query, true))
}

fun normalizeExitNodeId(input: String?, localNodeId: String = ""): String? {
    val value = input?.trim()?.lowercase().orEmpty()
    if (value.isEmpty()) return null
    require(value.matches(Regex("[0-9a-f]{64}"))) { "出口节点 Node ID 应为 64 位十六进制字符" }
    require(localNodeId.isBlank() || value != localNodeId.trim().lowercase()) { "不能将本机设为出口节点" }
    return value
}

fun Profile.checked(): Profile {
    val packages = splitTunnelPackages - selfPackage
    require(splitTunnelMode != SplitTunnelMode.INCLUDE || packages.isNotEmpty()) { "白名单至少选择一个应用" }
    require(dnsUpstreams.size <= 8 && dnsUpstreams.all(::validDns)) { "DNS 上游无效，最多 8 个 IP" }
    val normalizedExit = normalizeExitNodeId(exitNodeId, nodeId)
    require(normalizedExit == null || !dnsEnabled) { "开启全局出口节点时不能同时启用本地 DNS，避免上游 DNS 绕过出口节点" }
    return copy(splitTunnelPackages = packages, exitNodeId = normalizedExit)
}
