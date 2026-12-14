package com.Alive.Trace.overlay

import org.junit.Assert.assertEquals
import org.junit.Test

class LuaOutputTest {
    @Test fun overlappingConsumersUnsubscribeIndependently() {
        val first = mutableListOf<String>()
        val second = mutableListOf<String>()
        val a: (String) -> Unit = { first.add(it) }
        val b: (String) -> Unit = { second.add(it) }
        try {
            LuaOutput.subscribe(a)
            LuaOutput.subscribe(b)
            LuaOutput.emit("both")
            LuaOutput.unsubscribe(a)
            LuaOutput.emit("second")
            LuaOutput.unsubscribe(b)
            LuaOutput.emit("neither")
            assertEquals(listOf("both"), first)
            assertEquals(listOf("both", "second"), second)
        } finally {
            LuaOutput.unsubscribe(a)
            LuaOutput.unsubscribe(b)
        }
    }

    @Test fun failingConsumerDoesNotBlockOtherConsumers() {
        val received = mutableListOf<String>()
        val broken: (String) -> Unit = { error("test") }
        val healthy: (String) -> Unit = { received.add(it) }
        try {
            LuaOutput.subscribe(broken)
            LuaOutput.subscribe(healthy)
            LuaOutput.subscribe(healthy) // idempotent registration
            LuaOutput.emit("ok")
            assertEquals(listOf("ok"), received)
        } finally {
            LuaOutput.unsubscribe(broken)
            LuaOutput.unsubscribe(healthy)
        }
    }
}
