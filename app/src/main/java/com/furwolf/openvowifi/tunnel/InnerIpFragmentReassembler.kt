package com.furwolf.openvowifi.tunnel

import java.net.InetAddress
import java.util.TreeMap

/**
 * 隧道内层 IPv4 / IPv6 分片重组器：
 * - 未分片报文零开销直通返回
 * - 支持乱序分片重组（IPv4 Flags/Fragment Offset、IPv6 Fragment Extension Header 44）
 * - 收到完全一致的重复分片直接忽略（不破坏当前重组队列）
 * - 遇到错位重叠分片或总长冲突时清空对应重组队列并丢弃（RFC 5722）
 * - 内置超时淘汰、最大重组队列条目数及总缓冲字节数上限，防止内存泄漏或 DoS
 */
internal class InnerIpFragmentReassembler(
    private val timeoutMs: Long = 15_000L,
    private val maxEntries: Int = 32,
    private val maxPacketBytes: Int = 65_535,
    private val maxTotalBytes: Int = 256 * 1024
) {

    data class ReassembledPacket(
        val version: Int,
        val protocol: Int,
        val srcAddr: InetAddress,
        val payload: ByteArray
    )

    private data class FragmentKey(
        val version: Int,
        val srcKey: String,
        val dstKey: String,
        val protocol: Int,
        val identification: Long
    )

    private class ReassemblyEntry(
        val version: Int,
        val protocol: Int,
        val srcAddr: InetAddress,
        val createdAtMs: Long
    ) {
        val fragments = TreeMap<Int, ByteArray>()
        var totalLength: Int? = null
        var bufferedBytes: Int = 0
    }

    private val entries = LinkedHashMap<FragmentKey, ReassemblyEntry>()
    private var totalBufferedBytes = 0

    @Synchronized
    fun process(ipPkt: ByteArray, nowMs: Long = System.currentTimeMillis()): ReassembledPacket? {
        if (ipPkt.isEmpty()) return null
        purgeExpired(nowMs)

        return when ((ipPkt[0].toInt() ushr 4) and 0x0F) {
            4 -> processIpv4(ipPkt, nowMs)
            6 -> processIpv6(ipPkt, nowMs)
            else -> null
        }
    }

    @Synchronized
    fun clear() {
        entries.clear()
        totalBufferedBytes = 0
    }

    @Synchronized
    internal fun activeEntryCount(): Int = entries.size

    private fun processIpv4(ipPkt: ByteArray, nowMs: Long): ReassembledPacket? {
        if (ipPkt.size < 20) return null
        val ihl = (ipPkt[0].toInt() and 0x0F) * 4
        if (ihl < 20 || ihl > ipPkt.size) return null

        val totalLen = readUInt16(ipPkt, 2)
        if (totalLen < ihl || totalLen > ipPkt.size) return null

        val identification = readUInt16(ipPkt, 4).toLong()
        val flagsAndOffset = readUInt16(ipPkt, 6)
        val moreFragments = (flagsAndOffset and 0x2000) != 0
        val fragOffset = (flagsAndOffset and 0x1FFF) * 8
        val proto = ipPkt[9].toInt() and 0xFF
        val srcBytes = ipPkt.copyOfRange(12, 16)
        val dstBytes = ipPkt.copyOfRange(16, 20)
        val srcAddr = InetAddress.getByAddress(srcBytes)
        val payload = ipPkt.copyOfRange(ihl, totalLen)

        if (!moreFragments && fragOffset == 0) {
            if (payload.isEmpty()) return null
            return ReassembledPacket(version = 4, protocol = proto, srcAddr = srcAddr, payload = payload)
        }

        val key = FragmentKey(
            version = 4,
            srcKey = bytesKey(srcBytes),
            dstKey = bytesKey(dstBytes),
            protocol = proto,
            identification = identification
        )
        return feedFragment(
            key = key,
            version = 4,
            protocol = proto,
            srcAddr = srcAddr,
            fragOffset = fragOffset,
            moreFragments = moreFragments,
            fragPayload = payload,
            nowMs = nowMs
        )
    }

    private fun processIpv6(ipPkt: ByteArray, nowMs: Long): ReassembledPacket? {
        if (ipPkt.size < 40) return null
        val payloadLen = readUInt16(ipPkt, 4)
        val packetEnd = 40 + payloadLen
        if (packetEnd > ipPkt.size) return null

        val srcBytes = ipPkt.copyOfRange(8, 24)
        val dstBytes = ipPkt.copyOfRange(24, 40)
        val srcAddr = InetAddress.getByAddress(srcBytes)

        var nextHdr = ipPkt[6].toInt() and 0xFF
        var offset = 40

        // 遍历 IPv6 扩展头（若遇到 Fragment Header=44 则执行分片重组）
        while (true) {
            when (nextHdr) {
                44 -> {
                    if (offset + 8 > packetEnd) return null
                    val innerProto = ipPkt[offset].toInt() and 0xFF
                    val offAndFlags = readUInt16(ipPkt, offset + 2)
                    val fragOffset = offAndFlags and 0xFFF8
                    val moreFragments = (offAndFlags and 0x0001) != 0
                    val identification = readInt32(ipPkt, offset + 4).toLong() and 0xFFFFFFFFL
                    val fragPayload = ipPkt.copyOfRange(offset + 8, packetEnd)

                    if (!moreFragments && fragOffset == 0) {
                        if (fragPayload.isEmpty()) return null
                        return ReassembledPacket(version = 6, protocol = innerProto, srcAddr = srcAddr, payload = fragPayload)
                    }

                    val key = FragmentKey(
                        version = 6,
                        srcKey = bytesKey(srcBytes),
                        dstKey = bytesKey(dstBytes),
                        protocol = innerProto,
                        identification = identification
                    )
                    return feedFragment(
                        key = key,
                        version = 6,
                        protocol = innerProto,
                        srcAddr = srcAddr,
                        fragOffset = fragOffset,
                        moreFragments = moreFragments,
                        fragPayload = fragPayload,
                        nowMs = nowMs
                    )
                }
                0, 43, 60 -> {
                    // Hop-by-Hop / Routing / Destination Options
                    if (offset + 2 > packetEnd) return null
                    val extNext = ipPkt[offset].toInt() and 0xFF
                    val extLen = ((ipPkt[offset + 1].toInt() and 0xFF) + 1) * 8
                    if (offset + extLen > packetEnd) return null
                    nextHdr = extNext
                    offset += extLen
                }
                else -> {
                    if (offset >= packetEnd) return null
                    val payload = ipPkt.copyOfRange(offset, packetEnd)
                    return ReassembledPacket(version = 6, protocol = nextHdr, srcAddr = srcAddr, payload = payload)
                }
            }
        }
    }

    private fun feedFragment(
        key: FragmentKey,
        version: Int,
        protocol: Int,
        srcAddr: InetAddress,
        fragOffset: Int,
        moreFragments: Boolean,
        fragPayload: ByteArray,
        nowMs: Long
    ): ReassembledPacket? {
        if (fragPayload.isEmpty()) {
            removeEntry(key)
            return null
        }
        // 非尾片长度必须是 8 字节的整数倍 (RFC 791 / RFC 8200)
        if (moreFragments && (fragPayload.size % 8 != 0)) {
            removeEntry(key)
            return null
        }

        val fragEnd = fragOffset + fragPayload.size
        if (fragOffset < 0 || fragEnd > maxPacketBytes) {
            removeEntry(key)
            return null
        }

        var entry = entries[key]
        if (entry == null) {
            ensureCapacityForNewEntry(fragPayload.size)
            entry = ReassemblyEntry(version, protocol, srcAddr, nowMs)
            entries[key] = entry
        }

        // 先检查总长冲突
        if (!moreFragments) {
            val prevTotal = entry.totalLength
            if (prevTotal != null && prevTotal != fragEnd) {
                removeEntry(key)
                return null
            }
            for ((exStart, exBytes) in entry.fragments) {
                if (exStart + exBytes.size > fragEnd) {
                    removeEntry(key)
                    return null
                }
            }
            entry.totalLength = fragEnd
        } else {
            val existingTotal = entry.totalLength
            if (existingTotal != null && fragEnd > existingTotal) {
                removeEntry(key)
                return null
            }
        }

        // 检查重复与重叠：完全一样的重复分片直接忽略；真正错位重叠或内容冲突则清队列
        val exactSameStart = entry.fragments[fragOffset]
        if (exactSameStart != null) {
            if (exactSameStart.contentEquals(fragPayload)) {
                return tryAssemble(key, entry)
            }
            removeEntry(key)
            return null
        }

        val prevEntry = entry.fragments.floorEntry(fragOffset)
        if (prevEntry != null && prevEntry.key + prevEntry.value.size > fragOffset) {
            removeEntry(key)
            return null
        }
        val nextEntry = entry.fragments.ceilingEntry(fragOffset)
        if (nextEntry != null && fragEnd > nextEntry.key) {
            removeEntry(key)
            return null
        }

        // 确保总内存缓冲不超限（避免淘汰当前正在重组的条目）
        while (totalBufferedBytes + fragPayload.size > maxTotalBytes && entries.size > 1) {
            val oldestKey = entries.keys.firstOrNull { it != key } ?: break
            removeEntry(oldestKey)
        }
        if (totalBufferedBytes + fragPayload.size > maxTotalBytes) {
            removeEntry(key)
            return null
        }

        entry.fragments[fragOffset] = fragPayload
        entry.bufferedBytes += fragPayload.size
        totalBufferedBytes += fragPayload.size

        return tryAssemble(key, entry)
    }

    private fun tryAssemble(key: FragmentKey, entry: ReassemblyEntry): ReassembledPacket? {
        val totalLen = entry.totalLength ?: return null
        if (entry.bufferedBytes != totalLen) return null

        var cursor = 0
        for ((offset, chunk) in entry.fragments) {
            if (offset != cursor) return null
            cursor += chunk.size
        }
        if (cursor != totalLen) return null

        val assembled = ByteArray(totalLen)
        var pos = 0
        for ((_, chunk) in entry.fragments) {
            System.arraycopy(chunk, 0, assembled, pos, chunk.size)
            pos += chunk.size
        }
        removeEntry(key)
        return ReassembledPacket(
            version = entry.version,
            protocol = entry.protocol,
            srcAddr = entry.srcAddr,
            payload = assembled
        )
    }

    private fun purgeExpired(nowMs: Long) {
        val it = entries.entries.iterator()
        while (it.hasNext()) {
            val e = it.next()
            if (nowMs - e.value.createdAtMs > timeoutMs) {
                totalBufferedBytes = (totalBufferedBytes - e.value.bufferedBytes).coerceAtLeast(0)
                it.remove()
            }
        }
    }

    private fun ensureCapacityForNewEntry(incomingBytes: Int) {
        while (entries.size >= maxEntries || (totalBufferedBytes + incomingBytes > maxTotalBytes && entries.isNotEmpty())) {
            val oldest = entries.keys.firstOrNull() ?: break
            removeEntry(oldest)
        }
    }

    private fun removeEntry(key: FragmentKey) {
        val removed = entries.remove(key) ?: return
        totalBufferedBytes = (totalBufferedBytes - removed.bufferedBytes).coerceAtLeast(0)
    }

    private fun bytesKey(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append("0123456789abcdef"[v ushr 4])
            sb.append("0123456789abcdef"[v and 0x0F])
        }
        return sb.toString()
    }

    private fun readUInt16(d: ByteArray, o: Int): Int =
        ((d[o].toInt() and 0xFF) shl 8) or (d[o + 1].toInt() and 0xFF)

    private fun readInt32(d: ByteArray, o: Int): Int =
        ((d[o].toInt() and 0xFF) shl 24) or
            ((d[o + 1].toInt() and 0xFF) shl 16) or
            ((d[o + 2].toInt() and 0xFF) shl 8) or
            (d[o + 3].toInt() and 0xFF)
}
