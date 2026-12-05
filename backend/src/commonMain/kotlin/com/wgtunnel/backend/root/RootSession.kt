package com.wgtunnel.backend.root

import kotlinx.serialization.Serializable

/**
 * What a root VPN network needs to be torn down again, persisted so a restarted process (or the
 * cleanup script) can remove it. [bootId] ties it to the boot that created it, [dnsTable] is set
 * only while DNS capture rules and routes exist.
 */
@Serializable
data class RootSession(
    val netId: Int,
    val ifName: String,
    val uid: Int,
    val bootId: String,
    val uidRanges: List<UidRange> = emptyList(),
    val dnsCaptureRanges: List<UidRange> = emptyList(),
    val dnsTable: Int? = null,
)
