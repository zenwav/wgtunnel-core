package com.wgtunnel.backend.root

import kotlinx.serialization.Serializable

/**
 * What a root VPN network needs to be torn down again, persisted so a restarted process (or the
 * cleanup script) can remove it. [bootId] ties it to the boot that created it, [dnsTable] is set
 * only while DNS capture rules and routes exist. [id] names the session's own cleanup script, which
 * acts only while the session file still holds this id; files from before ids existed read as "".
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
    val id: String = "",
)
