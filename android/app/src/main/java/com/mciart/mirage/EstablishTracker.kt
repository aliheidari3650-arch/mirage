package com.mciart.mirage

import java.util.concurrent.atomic.AtomicLong

/**
 * Generation tracking for `establishTunnel` upcalls (gate fix item 2).
 *
 * Each establish attempt gets a generation. The waiting Rust-side thread
 * abandons its generation on the 9 s self-timeout; service destruction
 * invalidates all generations. Main-thread establish work must check
 * [isCurrent] after `Builder.establish()` returns (and before storing
 * the PFD): a stale generation closes the just-established PFD
 * immediately instead of storing it — Kotlin owns the PFD on every path
 * (success, denial, JNI failure, Rust timeout), per `jni.rs`.
 *
 * Android-free so the timeout/invalidation logic is JVM-unit-testable.
 */
class EstablishTracker {
    private val generation = AtomicLong(0)
    private val abandoned = java.util.Collections.newSetFromMap(
        java.util.concurrent.ConcurrentHashMap<Long, Boolean>()
    )

    /** Starts a new attempt; returns its generation (the only current one). */
    fun begin(): Long = generation.incrementAndGet()

    /** True while [gen] is the latest, non-abandoned attempt. */
    fun isCurrent(gen: Long): Boolean =
        gen > 0 && generation.get() == gen && gen !in abandoned

    /** Abandons [gen] (latch timeout): late main-thread work must not store. */
    fun abandon(gen: Long) {
        abandoned += gen
    }

    /** Service teardown: no generation is current any more. */
    fun invalidateAll() {
        generation.incrementAndGet()
    }
}
