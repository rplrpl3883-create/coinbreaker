package com.coinbreaker.app

import com.coinbreaker.app.analysis.ManifestParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

/**
 * Tests the real binary AXML parser against a hand-built minimal
 * AndroidManifest.xml (string pool + start/end element chunks).
 */
class ManifestParserTest {

    // ---- tiny little-endian writers ----
    private fun u16(v: Int) = byteArrayOf((v and 0xFF).toByte(), ((v ushr 8) and 0xFF).toByte())
    private fun u32(v: Int) = byteArrayOf(
        (v and 0xFF).toByte(), ((v ushr 8) and 0xFF).toByte(),
        ((v ushr 16) and 0xFF).toByte(), ((v ushr 24) and 0xFF).toByte()
    )
    private fun i32(v: Int) = u32(v)

    private sealed class AttrVal {
        class Str(val idx: Int) : AttrVal()
        class Bool(val b: Boolean) : AttrVal()
        class Num(val v: Int) : AttrVal()
    }

    private fun stringPool(strings: List<String>): ByteArray {
        val data = ByteArrayOutputStream()
        val offsets = mutableListOf<Int>()
        var pos = 0
        for (s in strings) {
            offsets.add(pos)
            val entry = ByteArrayOutputStream()
            entry.write(u16(s.length))
            for (c in s) entry.write(u16(c.code))
            entry.write(u16(0))
            var bytes = entry.toByteArray()
            // pad each string entry to a 4-byte boundary
            val pad = (4 - bytes.size % 4) % 4
            bytes += ByteArray(pad)
            data.write(bytes)
            pos += bytes.size
        }
        val dataBytes = data.toByteArray()
        val stringsStart = 28 + 4 * strings.size
        val out = ByteArrayOutputStream()
        out.write(u16(0x0001)); out.write(u16(28)); out.write(u32(28 + 4 * strings.size + dataBytes.size))
        out.write(u32(strings.size)); out.write(u32(0)); out.write(u32(0))
        out.write(u32(stringsStart)); out.write(u32(0))
        for (o in offsets) out.write(u32(o))
        out.write(dataBytes)
        return out.toByteArray()
    }

    private fun startElement(nameIdx: Int, attrs: List<Pair<Int, AttrVal>>): ByteArray {
        val out = ByteArrayOutputStream()
        val size = 36 + 20 * attrs.size
        out.write(u16(0x0102)); out.write(u16(16)); out.write(u32(size))
        out.write(u32(0)); out.write(i32(-1)); out.write(i32(-1)); out.write(i32(nameIdx))
        out.write(u16(36)); out.write(u16(20)); out.write(u16(attrs.size))
        out.write(u16(0)); out.write(u16(0)); out.write(u16(0))
        for ((nameIdx2, v) in attrs) {
            out.write(i32(-1)); out.write(i32(nameIdx2)); out.write(i32(-1))
            out.write(u16(8))
            out.write(byteArrayOf(0))
            when (v) {
                is AttrVal.Str -> { out.write(byteArrayOf(0x03)); out.write(i32(v.idx)) }
                is AttrVal.Bool -> { out.write(byteArrayOf(0x12)); out.write(i32(if (v.b) 1 else 0)) }
                is AttrVal.Num -> { out.write(byteArrayOf(0x10)); out.write(i32(v.v)) }
            }
        }
        return out.toByteArray()
    }

    private fun endElement(nameIdx: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(u16(0x0103)); out.write(u16(16)); out.write(u32(24))
        out.write(u32(0)); out.write(i32(-1)); out.write(i32(-1)); out.write(i32(nameIdx))
        return out.toByteArray()
    }

    private fun buildTestManifest(): ByteArray {
        // string pool indices
        val s = listOf(
            "manifest", // 0
            "package", // 1
            "com.test.app", // 2
            "versionCode", // 3
            "versionName", // 4
            "1.0", // 5
            "uses-permission", // 6
            "name", // 7
            "android.permission.CAMERA", // 8
            "application", // 9
            "debuggable", // 10
            "allowBackup", // 11
            "usesCleartextTraffic", // 12
            "activity", // 13
            "exported", // 14
            ".MainActivity", // 15
            "intent-filter", // 16
            "service", // 17
            ".SyncService" // 18
        )
        val chunks = ByteArrayOutputStream()
        chunks.write(stringPool(s))
        chunks.write(startElement(0, listOf(1 to AttrVal.Str(2), 3 to AttrVal.Num(42), 4 to AttrVal.Str(5))))
        chunks.write(startElement(6, listOf(7 to AttrVal.Str(8))))
        chunks.write(endElement(6))
        chunks.write(
            startElement(
                9, listOf(
                    10 to AttrVal.Bool(true),
                    11 to AttrVal.Bool(false),
                    12 to AttrVal.Bool(true)
                )
            )
        )
        // activity without an explicit exported flag, but with an intent-filter -> exported
        chunks.write(startElement(13, listOf(7 to AttrVal.Str(15))))
        chunks.write(startElement(16, emptyList()))
        chunks.write(endElement(16))
        chunks.write(endElement(13))
        // service with exported=false
        chunks.write(startElement(17, listOf(7 to AttrVal.Str(18), 14 to AttrVal.Bool(false))))
        chunks.write(endElement(17))
        chunks.write(endElement(9))
        chunks.write(endElement(0))
        val body = chunks.toByteArray()
        val out = ByteArrayOutputStream()
        out.write(u16(0x0003)); out.write(u16(8)); out.write(u32(8 + body.size))
        out.write(body)
        return out.toByteArray()
    }

    @Test
    fun `parses package version permissions flags and components`() {
        val info = ManifestParser(buildTestManifest()).parse()
        assertEquals("com.test.app", info.packageName)
        assertEquals(42, info.versionCode)
        assertEquals("1.0", info.versionName)
        assertEquals(listOf("android.permission.CAMERA"), info.permissions)
        assertTrue(info.debuggable)
        assertFalse(info.allowBackup)
        assertEquals(true, info.usesCleartextTraffic)
        assertEquals(2, info.components.size)
        val activity = info.components.first { it.type == "activity" }
        assertEquals(".MainActivity", activity.name)
        assertTrue("activity with intent-filter and no exported attr must be exported", activity.exported)
        val service = info.components.first { it.type == "service" }
        assertEquals(".SyncService", service.name)
        assertFalse(service.exported)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `garbage bytes are rejected`() {
        ManifestParser("this is not an AXML file".toByteArray()).parse()
    }

    @Test(expected = IllegalArgumentException::class)
    fun `empty bytes are rejected`() {
        ManifestParser(ByteArray(0)).parse()
    }
}
