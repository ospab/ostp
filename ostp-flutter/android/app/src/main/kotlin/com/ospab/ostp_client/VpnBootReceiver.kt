package com.ospab.ostp_client

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import androidx.core.content.ContextCompat

/** Starts the saved profile after unlock, only with the user's existing VPN consent. */
class VpnBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED || !enabled(context)) return
        val profile = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString("latest_config_json", null)
        if (!OstpTileService.usableConfig(profile) || VpnService.prepare(context) != null) return

        try {
            ContextCompat.startForegroundService(
                context,
                Intent(context, OstpVpnService::class.java).setAction(ACTION_BOOT_START),
            )
        } catch (e: RuntimeException) {
            Log.w("VpnBootReceiver", "Android refused the VPN startup request", e)
        }
    }

    companion object {
        const val ACTION_BOOT_START = "com.ospab.ostp.BOOT_START"
        private const val PREFS = "OstpPrefs"
        private const val KEY = "vpn_start_at_boot"

        fun enabled(context: Context): Boolean =
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY, false)

        fun setEnabled(context: Context, enabled: Boolean) {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putBoolean(KEY, enabled).apply()
        }
    }
}
