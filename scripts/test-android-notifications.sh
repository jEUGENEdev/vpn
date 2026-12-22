#!/usr/bin/env bash
# JVM-only. Run the actual Android monitor and builders with an in-memory
# notification sink. No emulator, Android permissions or network access needed.
set -euo pipefail
cd "$(dirname "$0")/.."
src=apps/android/app/src/main/java/dev/linevpn/app
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/Test.kt" <<'KOTLIN'
package android.content

class MainActivity
object Build { object VERSION { var SDK_INT = 35 } }
object ServiceInfo { const val FOREGROUND_SERVICE_TYPE_SPECIAL_USE = 1 }
object R { object drawable { const val ic_line = 1 } }
class Intent(context: Context, target: Class<MainActivity>, val action: String? = null)
object PendingIntent {
    const val FLAG_IMMUTABLE = 1
    const val FLAG_UPDATE_CURRENT = 2
    fun getActivity(c: Context, id: Int, i: Intent, flags: Int) = i
}
class Notification {
    companion object { const val VISIBILITY_PRIVATE = 0 }
    val text = mutableListOf<String>()
    var isPrivate = false
    var ongoing = false
    var open = false
    class BigTextStyle { fun bigText(s: String) = s }
    class Builder(c: Context, channel: String) {
        val n = Notification()
        fun setSmallIcon(i: Int) = this
        fun setContentTitle(s: String) = apply { n.text.add(s) }
        fun setContentText(s: String) = apply { n.text.add(s) }
        fun setStyle(s: String) = apply { n.text.add(s) }
        fun setContentIntent(i: Intent) = apply { n.open = true }
        fun setAutoCancel(b: Boolean) = this
        fun setOnlyAlertOnce(b: Boolean) = this
        fun setVisibility(v: Int) = apply { n.isPrivate = v == VISIBILITY_PRIVATE }
        fun setOngoing(b: Boolean) = apply { n.ongoing = b }
        fun build() = n
    }
}
object NotificationManager {
    const val IMPORTANCE_NONE = 0
    data class Channel(val importance: Int)
    fun getNotificationChannel(id: String): Channel? = Channel(1)
    var enabled = true
    var denyAlertOnce = false
    val notices = mutableListOf<Pair<Int, Notification>>()
    fun areNotificationsEnabled() = enabled
    val cancelled = mutableSetOf<Int>()
    fun cancel(id: Int) { cancelled.add(id) }
    fun notify(id: Int, n: Notification) {
        if (!enabled) throw SecurityException()
        if (id > 1 && denyAlertOnce) {
            denyAlertOnce = false
            throw SecurityException()
        }
        notices.add(id to n)
    }
}
object Prefs {
    val times = mutableMapOf<String, Long>()
    fun getLong(k: String, default: Long) = times[k] ?: default
    fun edit() = this
    fun clear() = apply { times.clear() }
    fun putLong(k: String, t: Long) = apply { times[k] = t }
    fun apply() {}
}
open class Context {
    fun getSystemService(t: Class<NotificationManager>) = NotificationManager
    fun getSharedPreferences(key: String, flags: Int) = Prefs
}
class JSONObject(val data: Map<String, Any>) {
    fun getLong(k: String) = data.getValue(k) as Long
    fun getBoolean(k: String) = data.getValue(k) as Boolean
    fun getString(k: String) = data.getValue(k) as String
    fun optLong(k: String) = data[k] as? Long ?: 0L
    fun optBoolean(k: String, default: Boolean = false) = data[k] as? Boolean ?: default
    fun optString(k: String, default: String) = data[k] as? String ?: default
    fun optJSONArray(k: String) = data[k] as? JSONArray
}
class JSONArray(val rows: List<JSONObject>) {
    fun length() = rows.size
    fun getJSONObject(i: Int) = rows[i]
}
object Mobile {
    var state = mapOf<String, Any>()
    fun url() = "http://127.0.0.1:1234/#token=fixture"
    var invalidated = false
    fun notificationsCurrent(v: Long) = !invalidated && state["version"] == v
    fun notificationSnapshot(guard: Boolean, lastEvent: Long) = state
}
object ControlUI { fun publish(url: String) {} }
object TestLog {
    fun w(tag: String, message: String) {}
}
class LineVpnService : Context() {
    val main = this
    val destroyed = false
    val isLockdownEnabled = false
    fun post(f: () -> Unit) = f()
    val monitoring: Any? = null
    val ACTION_CONSENT = "test"
    val START_NOT_STICKY = 2
    val START_STICKY = 1
    val starting = true
    var foreground: Notification? = null
    fun startForeground(id: Int, n: Notification, type: Int? = null) { check(id == 1); foreground = n }
    fun poll() = monitor()
KOTLIN
sed -n '/^    private var lastEvent/,/^    override fun onCreate/{ /override fun onCreate/!p; }
    /^    private fun notification(/,/^    override fun onStartCommand/{ /override fun onStartCommand/!p; }' "$src/LineVpnService.kt" | sed "s/android.util.Log/TestLog/" >> "$tmp/Test.kt"
sed -n '/^    override fun onStartCommand/,/if (starting) return START_STICKY/p' "$src/LineVpnService.kt" | sed 's/override fun/fun/' >> "$tmp/Test.kt"
echo 'error("Expected a running service") } }' >> "$tmp/Test.kt"
sed -n '/^object NativeNotifications/,$p' "$src/LineVpnService.kt" >> "$tmp/Test.kt"
cat >> "$tmp/Test.kt" <<'KOTLIN'
fun main() {
    val markers = listOf("private.invalid", "192.0.2.3", "2001:db8::1", "/test/fixture",
        "FixtureApp", "test-login", "test-token", "http://127.0.0.1:1234/#token=fixture")
    val secret = markers.joinToString(" ")
    val row = mapOf("id" to 1L, "at" to "2026-01-01T10:00:00Z", "kind" to "outage",
        "title" to secret, "message" to secret, "source" to secret, "target" to secret)
    Mobile.state = mapOf("version" to 1L, "guard" to false, "protection_blocked" to true, "status" to "network_error", "vpn_enabled" to true, "tunnel" to false,
        "login" to secret, "power_error" to secret, "events" to JSONArray(listOf(JSONObject(row))))
    val service = LineVpnService()
    val posted = NotificationManager.notices
    service.poll()
    check(posted.any { (id, n) -> id == 1 && n.ongoing })
    check(posted.any { (id, n) -> id == 2 && n.text.size >= 3 })
    check(posted.all { (_, n) -> n.open && n.text.none { s -> markers.any { s.contains(it) } } }) {
        "private data reached Android notification title, body or expanded text"
    }
    service.poll()
    LineVpnService().poll()
    check(posted.count { it.first == 2 } == 1) { "duplicate event on poll or restart" }
    var next = 1L
    NotificationManager.cancelled.clear()
    fun update(kind: String, status: String, enabled: Boolean, tunnel: Boolean): String {
        val event = JSONObject(row + mapOf("kind" to kind, "id" to ++next))
        Mobile.state = Mobile.state + mapOf("status" to status, "vpn_enabled" to enabled,
            "tunnel" to tunnel, "protection_blocked" to !tunnel, "events" to JSONArray(listOf(event)))
        service.poll()
        return posted.last { it.first == 1 }.second.text.last()
    }
    check(!update("recovered", "ready", true, false).contains("VPN работает"))
    check(update("recovered", "ready", true, true).contains("VPN работает"))
    check(posted.last { it.first == 2 }.second.text.first().contains("восстановлено"))
    check(update("revoked", "auth_required", true, true).contains("доступ", true))
    check(posted.last { it.first == 2 }.second.text.first().contains("отозван"))
    val alerts = posted.count { it.first == 2 }
    Prefs.times.clear() // Simulate expiration of all per-kind cooldowns.
    update("outage", "auth_required", true, true)
    update("revoked", "ready", true, true)
    check(posted.count { it.first == 2 } == alerts) { "stale outage or revocation at login boundary" }
    val count = posted.size
    check(update(secret, "disabled", false, false).contains("выключен"))
    check(posted.size == count + 1 && secret !in Prefs.times)
    NotificationManager.enabled = false
    val denied = LineVpnService()
    for (api in listOf(33, 35)) {
        Build.VERSION.SDK_INT = api
        denied.foreground = null
        denied.onStartCommand(null, 0, 1)
        check(denied.foreground?.ongoing == true) { "foreground gated on POST_NOTIFICATIONS" }
    }
    update("suggestion", "ready", true, true)
    NotificationManager.enabled = true
    service.poll()
    check(posted.none { it.first == 3 }) { "old event replayed after grant" }
    check(NotificationManager.cancelled.isEmpty())
    Mobile.state = Mobile.state + mapOf("version" to 2L, "login" to "second-user")
    update("suggestion", "ready", true, true)
    check(NotificationManager.cancelled == setOf(2, 3, 4)) { "profile reset left stale events or cancelled foreground" }
    update("application", "ready", true, true)
    check(posted.count { it.first == 3 } == 1 && posted.count { it.first == 4 } == 1)
    val delivered = posted.size
    Mobile.invalidated = true
    update("outage", "network_error", true, false)
    check(posted.size == delivered) { "stale snapshot reached the OS after cancellation" }
    Mobile.invalidated = false
    NotificationManager.denyAlertOnce = true
    service.poll()
    check(posted.size == delivered + 1 && posted.last().first == 1) { "unexpected alert on transient denial" }
    service.poll()
    service.poll()
    check(posted.size == delivered + 2 && posted.last().first == 2) { "unacknowledged event was lost or replayed" }
    Mobile.state = Mobile.state + mapOf("catalogue_pending" to true)
    update("unknown", "disabled", false, false)
    check(posted.none { it.second.text.first().contains("списка приложений") }) { "catalogue alert after OFF" }
    update("unknown", "ready", true, true)
    service.poll()
    check(posted.count { it.second.text.first().contains("списка приложений") } == 1) { "missing or repeated catalogue alert" }
    check(posted.all { (_, n) -> n.isPrivate && n.text.none { s -> markers.any { s.contains(it) } } })
    println("PASS: Android notification privacy, foreground and deduplication (JVM)")
}
KOTLIN
kotlinc -nowarn "$tmp/Test.kt" -include-runtime -d "$tmp/test.jar"
java -jar "$tmp/test.jar"
if grep -Eq '@JavascriptInterface fun notify|NativeNotifications\.' "$src/MainActivity.kt"; then
    echo 'Unexpected notification path from the WebView' >&2
    exit 1
fi
