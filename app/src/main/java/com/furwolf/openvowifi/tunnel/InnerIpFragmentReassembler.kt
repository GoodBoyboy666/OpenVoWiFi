package com.furwolf.openvowifi.tunnel

import java.net.InetAddress
import java.util.TreeMap

/**
 * 隧道内层 IPv4 / IPv6 分片重组器：
 * - 未分片报文零开销直通返回
 * - 支持乱序分片重组（IPv4 Flags/Fragment Offset、IPv6 扩展头及 Fragment Header 44）
 * - 支持 IPv6 分片重组后继续剥离后续扩展头并防嵌套 Fragment Header
 * - 收到完全一致的重复分片直接忽略（不破坏当前重组队列）
 * - 遇到错位重叠分片或总长冲突时清空对应重组队列并丢弃（RFC 5722）
 * - 基于单调时钟 (System.nanoTime) 执行超时淘汰，并限制最大条目数与总缓冲字节数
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
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is ReassembledPacket) return false
            return version == other.version &&
                protocol == other.protocol &&
                srcAddr == other.srcAddr &&
                payload.contentEquals(other.payload)
        }

        override fun hashCode(): Int {
            var result = version
            result = 31 * result + protocol
            result = 31 * result + srcAddr.hashCode()
            result = 31 * result + payload.contentHashCode()
            return result
        }
    }

    private data class FragmentKey(
        val version: Int,
        val srcAddr: InetAddress,
        val dstAddr: InetAddress,
        val protocol: Int,
        val identification: Long
    )

    private class ReassemblyEntry(
        val createdAtNanos: Long
    ) {
        val fragments = TreeMap<Int, ByteArray>()
        var totalLength: Int? = null
        var bufferedBytes: Int = 0
    }

    private val entries = LinkedHashMap<FragmentKey, ReassemblyEntry>()
    private var totalBufferedBytes = 0
    private val timeoutNanos: Long get() = timeoutMs * 1_000_000L

    @Synchronized
    fun evictExpired(nowNanos: Long = System.nanoTime()) {
        val it = entries.entries.iterator()
        while (it.hasNext()) {
            val e = it.next()
            if (nowNanos - e.value.createdAtNanos >= timeoutNanos) {
                totalBufferedBytes = (totalBufferedBytes - e.value.bufferedBytes).coerceAtLeast(0)
                it.remove()
            } else {
                break
            }
        }
    }

    @Synchronized
    fun process(ipPkt: ByteArray, nowNanos: Long = System.nanoTime()): ReassembledPacket? {
        if (ipPkt.isEmpty()) return null
        evictExpired(nowNanos)

        return when ((ipPkt[0].toInt() ushr 4) and 0x0F) {
            4 -> processIpv4(ipPkt, nowNanos)
            6 -> processIpv6(ipPkt, nowNanos)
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

    private fun processIpv4(ipPkt: ByteArray, nowNanos: Long): ReassembledPacket? {
        if (ipPkt.size < 20) return null
        val ihl = (ipPkt[0].toInt() and 0x0F) * 4
        if (ihl < 20 || ihl > ipPkt.size) return null

        val totalLen = readUInt16(ipPkt, 2)
        if (totalLen !in ihl..ipPkt.size) return null

        val identification = readUInt16(ipPkt, 4).toLong()
        val flagsAndOffset = readUInt16(ipPkt, 6)
        val moreFragments = (flagsAndOffset and 0x2000) != 0
        val fragOffset = (flagsAndOffset and 0x1FFF) * 8
        val proto = ipPkt[9].toInt() and 0xFF
        val srcAddr = InetAddress.getByAddress(ipPkt.copyOfRange(12, 16))
        val payload = ipPkt.copyOfRange(ihl, totalLen)

        if (!moreFragments && fragOffset == 0) {
            if (payload.isEmpty()) return null
            return ReassembledPacket(version = 4, protocol = proto, srcAddr = srcAddr, payload = payload)
        }

        val dstAddr = InetAddress.getByAddress(ipPkt.copyOfRange(16, 20))
        val key = FragmentKey(
            version = 4,
            srcAddr = srcAddr,
            dstAddr = dstAddr,
            protocol = proto,
            identification = identification
        )
        val assembled = feedFragment(key, fragOffset, moreFragments, payload, nowNanos) ?: return null
        return ReassembledPacket(version = 4, protocol = proto, srcAddr = srcAddr, payload = assembled)
    }

    private fun processIpv6(ipPkt: ByteArray, nowNanos: Long): ReassembledPacket? {
        if (ipPkt.size < 40) return null
        var end = 40 + readUInt16(ipPkt, 4)
        if (end > ipPkt.size) return null

        val srcAddr = InetAddress.getByAddress(ipPkt.copyOfRange(8, 24))
        var proto = ipPkt[6].toInt() and 0xFF
        var packet = ipPkt
        var offset = 40
        var sawFragment = false

        while (proto == 0 || proto == 43 || proto == 60 || proto == 44) {
            if (offset + 8 > end) return null
            val next = packet[offset].toInt() and 0xFF
            if (proto == 44) {
                if (sawFragment) return null
                sawFragment = true
                val offAndFlags = readUInt16(packet, offset + 2)
                val fragOffset = offAndFlags and 0xFFF8
                val moreFragments = (offAndFlags and 0x0001) != 0
                val identification = readInt32(packet, offset + 4).toLong() and 0xFFFFFFFFL
                offset += 8
                if (moreFragments || fragOffset > 0) {
                    val dstAddr = InetAddress.getByAddress(ipPkt.copyOfRange(24, 40))
                    val key = FragmentKey(
                        version = 6,
                        srcAddr = srcAddr,
                        dstAddr = dstAddr,
                        protocol = next,
                        identification = identification
                    )
                    val assembled = feedFragment(
                        key = key,
                        fragOffset = fragOffset,
                        moreFragments = moreFragments,
                        fragPayload = packet.copyOfRange(offset, end),
                        nowNanos = nowNanos
                    ) ?: return null
                    packet = assembled
                    offset = 0
                    end = packet.size
                }
            } else {
                val extLen = ((packet[offset + 1].toInt() and 0xFF) + 1) * 8
                if (offset + extLen > end) return null
                offset += extLen
            }
            proto = next
        }

        if (offset >= end) return null
        val ipPayload = if (offset == 0 && end == packet.size) packet else packet.copyOfRange(offset, end)
        if (ipPayload.isEmpty()) return null
        return ReassembledPacket(version = 6, protocol = proto, srcAddr = srcAddr, payload = ipPayload)
    }

    private fun feedFragment(
        key: FragmentKey,
        fragOffset: Int,
        moreFragments: Boolean,
        fragPayload: ByteArray,
        nowNanos: Long
    ): ByteArray? {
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
            entry = ReassemblyEntry(nowNanos)
            entries[key] = entry
        }

        // 检查总长冲突
        if (!moreFragments) {
            val prevTotal = entry.totalLength
            if (prevTotal != null && prevTotal != fragEnd) {
                removeEntry(key)
                return null
            }
            val last = entry.fragments.lastEntry()
            if (last != null && last.key + last.value.size > fragEnd) {
                removeEntry(key)
                return null
            }
            entry.totalLength = fragEnd
        } else {
            val existingTotal = entry.totalLength
            if (existingTotal != null && fragEnd >= existingTotal) {
                removeEntry(key)
                return null
            }
        }

        // 完全一样的重复分片直接忽略；真正错位重叠或内容冲突则清队列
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

        // 确保总缓冲字节数不超限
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

    private fun tryAssemble(key: FragmentKey, entry: ReassemblyEntry): ByteArray? {
        val totalLen = entry.totalLength ?: return null
        if (entry.bufferedBytes != totalLen) return null

        var cursor = 0
        for (offset in entry.fragments.keys) {
            if (offset != cursor) return null
            cursor += entry.fragments.getValue(offset).size
        }
        if (cursor != totalLen) return null

        val assembled = ByteArray(totalLen)
        var pos = 0
        for (chunk in entry.fragments.values) {
            System.arraycopy(chunk, 0, assembled, pos, chunk.size)
            pos += chunk.size
        }
        removeEntry(key)
        return assembled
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

    private fun readUInt16(d: ByteArray, o: Int): Int =
        ((d[o].toInt() and 0xFF) shl 8) or (d[o + 1].toInt() and 0xFF)

    private fun readInt32(d: ByteArray, o: Int): Int =
        ((d[o].toInt() and 0xFF) shl 24) or
            ((d[o + 1].toInt() and 0xFF) shl 16) or
            ((d[o + 2].toInt() and 0xFF) shl 8) or
            (d[o + 3].toInt() and 0xFF)
}
