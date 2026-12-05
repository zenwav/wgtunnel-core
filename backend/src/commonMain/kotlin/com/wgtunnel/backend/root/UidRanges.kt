package com.wgtunnel.backend.root

import kotlinx.serialization.Serializable

/** An inclusive uid range, passed to `ip rule` and `ndc` as `first-last`. */
@Serializable
data class UidRange(val first: Int, val last: Int) {
    fun toArg(): String = "$first-$last"
}

enum class AppSelection {
    ALL,
    INCLUDE,
    EXCLUDE,
}

/**
 * Uid range math for root VPN networks.
 *
 * An app id is `uid % PER_USER_RANGE`. Apps with an id in 10000..19999 also run an SDK sandbox
 * under `uid + 10000`. Every result is sorted, with overlapping and adjacent ranges merged.
 */
object UidRanges {
    const val PER_USER_RANGE = 100_000

    private const val FIRST_APP_ID = 10_000
    private const val LAST_APP_ID = 19_999
    private const val SANDBOX_OFFSET = 10_000
    private const val LAST_SANDBOX_ID = 29_999

    fun tunnelRanges(
        userId: Int,
        selection: AppSelection,
        appUids: Set<Int>,
        ownUid: Int,
        ownUidInside: Boolean,
        withSdkSandbox: Boolean,
    ): List<UidRange> {
        val base = userId * PER_USER_RANGE
        val userRange = UidRange(base, base + PER_USER_RANGE - 1)
        return when (selection) {
            AppSelection.ALL -> listOf(userRange)
            AppSelection.INCLUDE -> {
                val uids = if (ownUidInside) appUids + ownUid else appUids
                merge(withSandbox(uids, withSdkSandbox).map { UidRange(it, it) })
            }
            AppSelection.EXCLUDE -> {
                val uids = if (ownUidInside) appUids - ownUid else appUids
                subtract(listOf(userRange), pointRanges(withSandbox(uids, withSdkSandbox)))
            }
        }
    }

    /**
     * Narrows [tunnelRanges] to the app uids of [userId], plus their sandbox uids when
     * [withSdkSandbox], and drops [excludedUids] and the sandbox uids of those.
     */
    fun dnsCaptureRanges(
        tunnelRanges: List<UidRange>,
        userId: Int,
        excludedUids: Set<Int>,
        withSdkSandbox: Boolean,
    ): List<UidRange> {
        val base = userId * PER_USER_RANGE
        val lastId = if (withSdkSandbox) LAST_SANDBOX_ID else LAST_APP_ID
        val apps = listOf(UidRange(base + FIRST_APP_ID, base + lastId))
        val kept = intersect(merge(tunnelRanges), apps)
        return subtract(kept, pointRanges(withSandbox(excludedUids, withSdkSandbox)))
    }

    fun uidsFor(packages: Collection<String>, lookup: (String) -> Int?): Set<Int> =
        packages.mapNotNullTo(linkedSetOf(), lookup)

    private fun withSandbox(uids: Set<Int>, withSdkSandbox: Boolean): Set<Int> {
        if (!withSdkSandbox) return uids
        val all = HashSet(uids)
        for (uid in uids) {
            if (uid % PER_USER_RANGE in FIRST_APP_ID..LAST_APP_ID) all += uid + SANDBOX_OFFSET
        }
        return all
    }

    private fun pointRanges(uids: Set<Int>): List<UidRange> = merge(uids.map { UidRange(it, it) })

    private fun merge(ranges: List<UidRange>): List<UidRange> {
        if (ranges.isEmpty()) return emptyList()
        val sorted = ranges.sortedBy { it.first }
        val out = ArrayList<UidRange>(sorted.size)
        var current = sorted[0]
        for (i in 1 until sorted.size) {
            val next = sorted[i]
            if (next.first <= current.last.toLong() + 1) {
                if (next.last > current.last) current = UidRange(current.first, next.last)
            } else {
                out += current
                current = next
            }
        }
        out += current
        return out
    }

    /** [from] and [remove] must both be sorted and merged. */
    private fun subtract(from: List<UidRange>, remove: List<UidRange>): List<UidRange> {
        val out = ArrayList<UidRange>()
        var j = 0
        for (range in from) {
            while (j < remove.size && remove[j].last < range.first) j++
            var start = range.first
            var k = j
            while (start <= range.last && k < remove.size && remove[k].first <= range.last) {
                val cut = remove[k]
                if (cut.first > start) out += UidRange(start, cut.first - 1)
                start = cut.last + 1
                k++
            }
            if (start <= range.last) out += UidRange(start, range.last)
        }
        return out
    }

    private fun intersect(a: List<UidRange>, b: List<UidRange>): List<UidRange> {
        val out = ArrayList<UidRange>()
        for (x in a) {
            for (y in b) {
                val first = maxOf(x.first, y.first)
                val last = minOf(x.last, y.last)
                if (first <= last) out += UidRange(first, last)
            }
        }
        return merge(out)
    }
}
