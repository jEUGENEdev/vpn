package dev.linevpn.app

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.system.OsConstants
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.MessageDigest
import org.json.JSONObject
import org.json.JSONArray

// Attribute the actual captured socket. Foreground-app guesses and reverse DNS
// are deliberately not used: neither proves which application opened a socket.
class ApplicationResolver(private val context: Context) {
    fun resolve(network: String, source: String, sourcePort: Long, destination: String, destinationPort: Long): String {
        return try {
            val protocol = when (network) { "tcp" -> OsConstants.IPPROTO_TCP; "udp" -> OsConstants.IPPROTO_UDP; else -> return "" }
            val manager = context.getSystemService(ConnectivityManager::class.java)
            val uid = manager.getConnectionOwnerUid(protocol,
                InetSocketAddress(InetAddress.getByName(source), sourcePort.toInt()),
                InetSocketAddress(InetAddress.getByName(destination), destinationPort.toInt()))
            if (uid < 10000) return ""
            val pm = context.packageManager
            val packages = pm.getPackagesForUid(uid) ?: return ""
            // Shared UIDs do not identify a unique app. Selective VPN access stays denied.
            if (packages.size != 1) return ""
            application(packages[0], uid)?.toString() ?: ""
        } catch (_: Exception) { "" }
    }

    private fun application(name: String, expectedUid: Int? = null): JSONObject? {
        val pm = context.packageManager
        val info = pm.getPackageInfo(name, PackageManager.GET_SIGNING_CERTIFICATES)
        val app = checkNotNull(info.applicationInfo)
        check(expectedUid == null || app.uid == expectedUid) { "UID приложения изменился" }
        // An allowlist is enforced by UID. Never admit another package merely
        // because it shares a UID with an approved package.
        if (app.uid < 10000) return null
        // Missing metadata is a failed scan, not evidence of removal. Only
        // a confirmed shared UID makes an installed package ineligible.
        val owners = checkNotNull(pm.getPackagesForUid(app.uid))
        check(name in owners) { "Android не подтвердил владельца UID" }
        if (owners.size != 1) return null
        val signatures = checkNotNull(info.signingInfo?.apkContentsSigners)
        check(signatures.isNotEmpty()) { "Android не подтвердил подпись приложения" }
        val signer = signatures.map { digest(it.toByteArray()) }.sorted().joinToString(":")
        var label = pm.getApplicationLabel(app).toString().ifBlank { name }.take(200)
        // Go bounds UTF-8 bytes, not UTF-16 characters. A long localized label
        // must not make the complete installed-app catalogue invalid.
        while (label.toByteArray(Charsets.UTF_8).size > 200) label = label.dropLast(1)
        return JSONObject().put("id", digest(("android\n$name\n$signer").toByteArray(Charsets.UTF_8)))
            .put("name", label).put("path", name).put("platform", "android").put("android_uid", app.uid)
    }

    fun selected(name: String): JSONObject? {
        val pm = context.packageManager
        if (pm.checkPermission(android.Manifest.permission.INTERNET, name) != PackageManager.PERMISSION_GRANTED) return null
        return try { application(name) }
            catch (_: PackageManager.NameNotFoundException) { null }
    }

    private fun networkApplications() = context.packageManager.getInstalledApplications(0).filter {
        it.uid >= 10000 && context.packageManager.checkPermission(android.Manifest.permission.INTERNET, it.packageName) == PackageManager.PERMISSION_GRANTED
    }

    fun choices(): JSONArray {
        val pm = context.packageManager
        val result = JSONArray()
        for (app in networkApplications()) {
            if (pm.getPackagesForUid(app.uid)?.singleOrNull() != app.packageName) continue
            result.put(JSONObject().put("path", app.packageName).put("name", pm.getApplicationLabel(app).toString().take(200)))
        }
        return result
    }

    fun installed(): JSONArray {
        val result = JSONArray()
        for (app in networkApplications().sortedBy { it.packageName }) {
            try {
                application(app.packageName, app.uid)?.let { result.put(it) }
            } catch (_: PackageManager.NameNotFoundException) { /* Uninstalled during enumeration. */ }
        }
        check(result.length() <= 512) { "Слишком много установленных приложений" }
        return result
    }

    fun applyScope(builder: android.net.VpnService.Builder, all: Boolean, applications: String) {
        if (all) return
        val requested = JSONArray(applications)
        check(requested.length() <= 512) { "Слишком много разрешений приложений" }
        // Zero addAllowedApplication calls means ALL applications on Android.
        // The VPN app anchors an empty allowlist; its upstream sockets already
        // use protect(). No foreign package gets access through this anchor.
        builder.addAllowedApplication(context.packageName)
        for (i in 0 until requested.length()) {
            val expected = requested.getJSONObject(i)
            val name = expected.getString("path")
            val actual = selected(name)
            check(actual != null && actual.getString("id") == expected.getString("id") &&
                (!expected.has("android_uid") || actual.getInt("android_uid") == expected.getInt("android_uid"))) {
                "Android не подтвердил подпись и UID приложения"
            }
            builder.addAllowedApplication(name)
        }
    }
    private fun digest(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }
}
