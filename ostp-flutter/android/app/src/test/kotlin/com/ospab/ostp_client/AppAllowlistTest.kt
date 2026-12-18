package com.ospab.ostp_client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class AppAllowlistTest {
    @Test
    fun refusesAnEmptySelection() {
        assertThrows(IllegalArgumentException::class.java) {
            applyAppAllowlist(emptyList()) { error("No package should be added") }
        }
    }

    @Test
    fun refusesWhenNoneOfTheSelectedAppsCanBeAdded() {
        assertThrows(IllegalArgumentException::class.java) {
            applyAppAllowlist(listOf("test.removed", "test.also.removed")) { false }
        }
    }

    @Test
    fun keepsEveryInstalledAppInAMixedList() {
        val added = mutableListOf<String>()
        applyAppAllowlist(listOf("test.first", "test.removed", "test.last")) { name ->
            if (name == "test.removed") false else added.add(name)
        }
        assertEquals(listOf("test.first", "test.last"), added)
    }
}
