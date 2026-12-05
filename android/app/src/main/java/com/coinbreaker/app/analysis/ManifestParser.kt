package com.coinbreaker.app.analysis

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Real binary AndroidManifest.xml (AXML) parser.
 *
 * AndroidManifest.xml inside an APK is a binary XML file: a string pool
 * followed by chunks (start-namespace, start-element, end-element, …).
 * This parser reads the string pool (UTF-8 and UTF-16), walks the element
 * chunks and resolves typed attribute values — it does not guess from raw
 * text. It is a subset of the AXML spec, enough to extract the package,
 * version, permissions, application flags and exported components.
 */
class ManifestParser(private val bytes: ByteArray) {

    data class Component(val type: String, val name: String, val exported: Boolean)

    data class ManifestInfo(
        val packageName: String,
        val versionCode: Int,
        val versionName: String?,
        val permissions: List<String>,
        val components: List<Component>,
        val debuggable: Boolean,
        val allowBackup: Boolean,
        val usesCleartextTraffic: Boolean?,
        val hasNetworkSecurityConfig: Boolean
    )

    private val buf: ByteBuffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
    private var strings: List<String> = emptyList()

    private fun u16(pos: Int): Int = buf.getShort(pos).toInt() and 0xFFFF
    private fun u32(pos: Int): Int = buf.getInt(pos)
    private fun i32(pos: Int): Int = buf.getInt(pos)

    fun parse(): ManifestInfo {
        if (bytes.size < 8 || u16(0) != 0x0003) {
            throw IllegalArgumentException("Not a binary AndroidManifest.xml (bad file type)")
        }
        var packageName = ""
        var versionCode = 0
        var versionName: String? = null
        val permissions = mutableListOf<String>()
        val components = mutableListOf<Component>()
        var debuggable = false
        var allowBackup = true
        var usesCleartextTraffic: Boolean? = null
        var hasNetworkSecurityConfig = false

        var pos = 8
        val stack = ArrayDeque<Frame>()
        while (pos + 8 <= bytes.size) {
            val chunkType = u16(pos)
            val chunkSize = u32(pos + 4)
            if (chunkSize < 8 || pos + chunkSize > bytes.size + 8) break
            when (chunkType) {
                0x0001 -> parseStringPool(pos)
                0x0102 -> {
                    val nameIdx = i32(pos + 20)
                    val elementName = strings.getOrNull(nameIdx) ?: ""
                    val attrStart = u16(pos + 24)
                    val attrSize = u16(pos + 26)
                    val attrCount = u16(pos + 28)
                    val attrs = mutableMapOf<String, String>()
                    val attrsBase = pos + attrStart
                    for (i in 0 until attrCount) {
                        val a = attrsBase + i * (if (attrSize > 0) attrSize else 20)
                        if (a + 20 > bytes.size) break
                        val attrNameIdx = i32(a + 4)
                        val raw = i32(a + 8)
                        val dataType = buf.get(a + 15).toInt() and 0xFF
                        val data = i32(a + 16)
                        val attrName = strings.getOrNull(attrNameIdx) ?: continue
                        attrs[attrName] = resolveValue(raw, dataType, data)
                    }
                    if (elementName == "intent-filter") {
                        stack.lastOrNull()?.hasIntentFilter = true
                    }
                    when (elementName) {
                        "manifest" -> {
                            packageName = attrs["package"] ?: ""
                            versionCode = attrs["versionCode"]?.toIntOrNull() ?: 0
                            versionName = attrs["versionName"]
                        }
                        "uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m" -> {
                            attrs["name"]?.let { permissions.add(it) }
                        }
                        "application" -> {
                            debuggable = toBool(attrs["debuggable"])
                            allowBackup = attrs["allowBackup"]?.let { toBool(it) } ?: true
                            usesCleartextTraffic = attrs["usesCleartextTraffic"]?.let { toBool(it) }
                            hasNetworkSecurityConfig = attrs["networkSecurityConfig"] != null
                        }
                    }
                    stack.addLast(Frame(elementName, attrs, false))
                }
                0x0103 -> {
                    val frame = if (stack.isNotEmpty()) stack.removeLast() else null
                    if (frame != null && frame.name in COMPONENT_TYPES) {
                        val exported = frame.attrs["exported"]?.let { toBool(it) }
                            ?: frame.hasIntentFilter
                        components.add(Component(frame.name, frame.attrs["name"] ?: "", exported))
                    }
                }
                else -> { /* namespace / resource-map / text chunks: ignored */ }
            }
            pos += chunkSize
        }
        if (packageName.isEmpty()) {
            throw IllegalArgumentException("No manifest element with a package name found")
        }
        return ManifestInfo(
            packageName, versionCode, versionName, permissions, components,
            debuggable, allowBackup, usesCleartextTraffic, hasNetworkSecurityConfig
        )
    }

    private fun resolveValue(raw: Int, dataType: Int, data: Int): String {
        if (raw != -1) return strings.getOrNull(raw) ?: ""
        return when (dataType) {
            0x03 -> strings.getOrNull(data) ?: ""          // TYPE_STRING
            0x12 -> (data != 0).toString()                 // TYPE_INT_BOOLEAN
            0x10 -> data.toString()                        // TYPE_INT_DEC
            0x11 -> "0x" + data.toUInt().toString(16)      // TYPE_INT_HEX
            0x04 -> Float.fromBits(data).toString()        // TYPE_FLOAT
            else -> data.toString()
        }
    }

    private fun toBool(v: String?): Boolean = v == "true" || v == "1"

    private fun parseStringPool(chunkPos: Int) {
        val stringCount = u32(chunkPos + 8)
        val flags = u32(chunkPos + 16)
        val stringsStart = u32(chunkPos + 20)
        val offsetsBase = chunkPos + 28
        val dataBase = chunkPos + stringsStart
        val utf8 = (flags and 0x100) != 0
        val out = ArrayList<String>(stringCount)
        for (i in 0 until stringCount) {
            val off = u32(offsetsBase + i * 4)
            out.add(readString(dataBase + off, utf8))
        }
        strings = out
    }

    private fun readString(pos: Int, utf8: Boolean): String {
        return try {
            if (utf8) {
                var p = pos
                var b = buf.get(p).toInt() and 0xFF; p++
                if (b and 0x80 != 0) { b = ((b and 0x7F) shl 8) or (buf.get(p).toInt() and 0xFF); p++ }
                var len = buf.get(p).toInt() and 0xFF; p++
                if (len and 0x80 != 0) { len = ((len and 0x7F) shl 8) or (buf.get(p).toInt() and 0xFF); p++ }
                val arr = ByteArray(len)
                for (i in 0 until len) arr[i] = buf.get(p + i)
                String(arr, Charsets.UTF_8)
            } else {
                var len = u16(pos)
                var p = pos + 2
                if (len and 0x8000 != 0) {
                    len = ((len and 0x7FFF) shl 16) or u16(p); p += 2
                }
                val chars = CharArray(len)
                for (i in 0 until len) chars[i] = buf.getChar(p + i * 2)
                String(chars)
            }
        } catch (e: Exception) {
            ""
        }
    }

    private class Frame(val name: String, val attrs: Map<String, String>, var hasIntentFilter: Boolean)

    companion object {
        val COMPONENT_TYPES = setOf("activity", "activity-alias", "service", "receiver", "provider")
    }
}
