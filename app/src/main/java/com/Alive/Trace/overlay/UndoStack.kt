package com.Alive.Trace.overlay

/** 当前目标的修改记录。写入与撤回由 Freezer 的写锁串行化。 */
internal object UndoStack {
    private data class Edit(val addr: Long, val before: ByteArray, val after: ByteArray) {
        fun indexOf(address: Long): Int {
            val offset = address - addr
            return if (offset >= 0 && offset < before.size) offset.toInt() else -1
        }
    }

    private val edits = ArrayList<Edit>()
    private var generation = -1L

    @Synchronized
    fun reset(target: Long) {
        edits.clear()
        generation = target
    }

    @Synchronized
    fun record(target: Long, addr: Long, before: ByteArray, after: ByteArray) {
        if (target != generation || before.contentEquals(after)) return
        // 连续修改同一段时只保留第一次的原值。
        val last = edits.lastOrNull()
        if (last != null && last.addr == addr && last.after.contentEquals(before)) {
            edits.removeAt(edits.lastIndex)
            if (!last.before.contentEquals(after)) edits.add(Edit(addr, last.before, after))
        } else {
            edits.add(Edit(addr, before, after))
        }
    }

    @Synchronized
    fun original(target: Long, addr: Long, width: Int, raw: Long?): ByteArray? {
        if (target != generation) return null
        val first = edits.firstOrNull { it.addr == addr } ?: return null
        if (width <= 0 || raw == null) {
            return first.before.copyOf(if (width > 0) minOf(first.before.size, width) else first.before.size)
        }
        val result = ByteArray(width) { (raw ushr (it * 8)).toByte() }
        for (index in edits.indices.reversed()) {
            val edit = edits[index]
            if (edit.addr == addr) edit.before.copyInto(result, endIndex = minOf(width, edit.before.size))
        }
        return result
    }

    @Synchronized
    fun contains(target: Long, addr: Long): Boolean =
        target == generation && edits.any { it.addr == addr }

    // 按时间倒序撤回该地址的修改。重叠字节保留其他地址较新的写入，
    // 同时更新其撤回基线，避免以后撤回时重新引入已撤回的数据。
    fun restore(target: Long, addr: Long, write: (Long, ByteArray) -> Boolean): Boolean {
        while (true) {
            val work = synchronized(this) {
                if (target != generation) return false
                val index = edits.indexOfLast { it.addr == addr }
                if (index < 0) return true
                val edit = edits[index]
                val restored = edit.before.copyOf()
                val later = arrayOfNulls<Edit>(restored.size)
                for (i in index + 1 until edits.size) {
                    val other = edits[i]
                    for (offset in restored.indices) {
                        val position = other.indexOf(edit.addr + offset)
                        if (position >= 0) {
                            if (later[offset] == null) later[offset] = other
                            restored[offset] = other.after[position]
                        }
                    }
                }
                Triple(edit, restored, later)
            }
            val (edit, restored, later) = work
            if (!write(edit.addr, restored)) return false
            synchronized(this) {
                if (target != generation) return false
                for (offset in later.indices) {
                    val other = later[offset] ?: continue
                    other.before[other.indexOf(edit.addr + offset)] = edit.before[offset]
                }
                edits.remove(edit)
            }
        }
    }
}
