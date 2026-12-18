package com.mciart.mirage

/**
 * Pure decision logic for underlying-network change events (gate fixes
 * items 4 + round 2 item 2).
 *
 * Fed from TWO callbacks in the service: the default-network callback
 * (VPN lifecycle) and a non-VPN INTERNET network callback (physical
 * networks are reported even while our VPN is the process default, so
 * underlay loss/switch/airplane-mode are seen while connected).
 *
 * Rules:
 * - VPN-network events never restart the tunnel (avoid the
 *   establish → VPN-default → event → restart loop).
 * - Until [markInitialised] (end of the registration burst, during
 *   which every currently-present network is reported), events only
 *   update tracking — retargeting to a validated network is silent.
 * - After that: a switch away from a *validated* tracked network, a
 *   genuine loss (capabilities gone, not a default-switch artifact),
 *   a validated switch, or VALIDATED loss on the tracked network each
 *   restart exactly once. Repeat events for the same network never
 *   re-restart.
 *
 * Android-free (opaque string keys) so the decision table is
 * JVM-unit-testable.
 */
class UnderlyingNetworkTracker {

    @Volatile
    private var underlyingKey: String? = null

    @Volatile
    private var vpnActive = false

    @Volatile
    private var initialised = false

    private val vpnKeys = mutableSetOf<String>()
    private val validatedByKey = mutableMapOf<String, Boolean>()

    @Synchronized
    fun markInitialised() {
        initialised = true
    }

    fun isInitialised(): Boolean = initialised

    /**
     * @param validated whether capabilities at availability time already
     * show VALIDATED (used to prefer a working network during the burst).
     */
    @Synchronized
    fun onAvailable(key: String, isVpn: Boolean, validated: Boolean = false): Boolean {
        if (isVpn) {
            vpnKeys += key
            vpnActive = true
            return false
        }
        validatedByKey[key] = validatedByKey[key] == true || validated
        val current = underlyingKey
        return when {
            current == null -> {
                underlyingKey = key
                false
            }
            current == key -> false
            else -> {
                val currentValidated = validatedByKey[current] == true
                // During the initial registration burst, prefer an already-validated
                // network over an unvalidated one. After initialisation, switching to
                // a newly available underlying network restarts the tunnel.
                if (!initialised && !validated && currentValidated) {
                    false
                } else {
                    underlyingKey = key
                    initialised && currentValidated
                }
            }
        }
    }

    /**
     * @param stillExists true when ConnectivityManager still reports
     * capabilities for this network (default-switch artifact, not a loss).
     */
    @Synchronized
    fun onLost(key: String, stillExists: Boolean): Boolean {
        validatedByKey.remove(key)
        if (key in vpnKeys) {
            vpnKeys -= key
            if (vpnKeys.isEmpty()) vpnActive = false
            return false
        }
        if (stillExists) return false
        return if (key == underlyingKey) {
            underlyingKey = null
            initialised
        } else {
            false
        }
    }

    @Synchronized
    fun onCapabilities(key: String, isVpn: Boolean, validated: Boolean): Boolean {
        if (isVpn) return false
        val wasValidated = validatedByKey[key] == true
        validatedByKey[key] = validated
        val current = underlyingKey
        return when {
            current == null -> {
                if (validated) underlyingKey = key
                false
            }
            validated && key != current -> {
                // A different network became validated: underlying switched.
                val restart = initialised && validatedByKey[current] == true
                underlyingKey = key
                restart
            }
            // Only trigger a restart on a TRUE -> FALSE validation transition
            // so RSSI / link-speed callbacks on an unvalidated/captive network
            // do not cause an endless restart storm.
            wasValidated && !validated && key == current -> initialised
            else -> false
        }
    }

    /** Key of the tracked underlying (non-VPN) network, if any. */
    fun currentUnderlyingKey(): String? = underlyingKey

    fun isVpnActive(): Boolean = vpnActive

    /** Whether [key] is currently reported VALIDATED. */
    @Synchronized
    fun isValidated(key: String): Boolean = validatedByKey[key] == true
}
