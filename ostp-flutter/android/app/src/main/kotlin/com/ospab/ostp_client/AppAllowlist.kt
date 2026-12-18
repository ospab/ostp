package com.ospab.ostp_client

/** Applies all selected packages, refusing Android's empty-list fallback to all apps. */
internal fun applyAppAllowlist(packages: List<String>, addIfInstalled: (String) -> Boolean) {
    require(packages.count(addIfInstalled) > 0) {
        "Proxy Mode needs at least one installed app. Select one in App routing or switch to Bypass Mode."
    }
}
