package dev.linevpn.app

import android.app.*
import android.content.Intent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.IntentFilter
import android.net.VpnService
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.LinkProperties
import android.os.*
import android.content.pm.ServiceInfo
import mobile.Mobile
import mobile.Protector
import org.json.JSONObject
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class LineVpnService : VpnService() {
    // Go has one process-wide session. Queue the previous instance's teardown
    // before a replacement can start. Do not join the worker from Android.
    companion object {
        const val ACTION_CONSENT = "dev.linevpn.app.CONSENT"
        private val worker = ScheduledThreadPoolExecutor(1).apply { removeOnCancelPolicy = true }
    }
    private var monitoring: ScheduledFuture<*>? = null
    private val waiting = AtomicReference<CountDownLatch?>()
    private val refreshQueued = AtomicBoolean()
    private var cleanupQueued = false
    private val main = Handler(Looper.getMainLooper())
    private var starting = false
    @Volatile private var destroyed = false
    @Volatile private var revoked = false
    private val tunnelLock = Any()
    private var retainedTunnel: ParcelFileDescriptor? = null
    private fun releaseTunnel() = synchronized(tunnelLock) {
        retainedTunnel?.close()
        retainedTunnel = null
    }
    private val applicationResolver by lazy { ApplicationResolver(this) }
    private val packagesChanged = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (destroyed || intent.getBooleanExtra(Intent.EXTRA_REPLACING, false) && intent.action == Intent.ACTION_PACKAGE_REMOVED) return
            if (!refreshQueued.compareAndSet(false, true)) return
            worker.execute {
                refreshQueued.set(false)
                if (!destroyed) try { Mobile.refreshApplications() }
                catch (_: Exception) {
                    if (destroyed) return@execute
                    android.util.Log.e("LineVPN", "Application scope update failed")
                    // The monitor reports the independent, retryable scan
                    // error only while the current session is still enabled.
                    monitor()
                }
            }
        }
    }
    // Worker only. Read without consuming. Advance the cursor only after
    // delivery, rate limiting, or skipping an obsolete or opted-out event.
    private var lastEvent = 0L
    private var lastText = ""
    private var lastVersion = 0L
    private var published = ""

    private fun publishControlURL(url: String) {
        if (url == published) return
        published = url
        main.post { if (!destroyed) ControlUI.publish(url) }
    }

    private fun monitor() {
        if (destroyed) return
        try {
            val snapshot = JSONObject(Mobile.notificationSnapshot(isLockdownEnabled, lastEvent))
            val version = snapshot.optLong("version")
            fun current() = !destroyed && Mobile.notificationsCurrent(version) && !destroyed
            if (version == 0L) {
                val text = "Служба VPN недоступна. Повторяем запуск автоматически."
                if (!destroyed && text != lastText) {
                    getSystemService(NotificationManager::class.java).notify(1, notification(text))
                    lastText = text
                }
                return
            }
            if (!current()) return
            val manager = getSystemService(NotificationManager::class.java)
            if (lastVersion != version) {
                NativeNotifications.clear(manager)
                if (lastVersion != 0L) getSharedPreferences("notices", 0).edit().clear().apply()
                lastVersion = version
            }
            val status = snapshot.getString("status")
            publishControlURL(if (status == "permission_required") "" else Mobile.url())
            val lockdown = snapshot.getBoolean("guard")
            val text = when {
                status == "system_blocked" -> "Android блокирует интернет: не удалось запустить прямой режим. Откройте приложение."
                status == "stopped" -> "Служба VPN остановлена. Защита при остановке зависит от блокировки без VPN в Android."
                status == "permission_required" -> "Для подключения откройте «Сеть» и подтвердите разрешение Android."
                status == "network_error" && snapshot.optBoolean("vpn_enabled") -> "Не удалось запустить VPN. Повторяем подключение автоматически."
                status == "network_error" -> "Не удалось выключить VPN. Откройте «Сеть» и повторите выключение."
                snapshot.optBoolean("power_transition") -> "Переключаем VPN и сетевые настройки…"
                !snapshot.optBoolean("vpn_enabled", true) -> "VPN выключен. Трафик идёт напрямую."
                status == "auth_required" -> "Доступ к VPN отозван или истёк. Откройте приложение и войдите снова."
                snapshot.optBoolean("partial_outage") -> "Сбой части VPN-соединений. Прямое подключение для них запрещено."
                snapshot.optBoolean("protection_blocked") -> "VPN недоступен. Защищённые соединения ожидают восстановления."
                snapshot.optBoolean("sync_pending") -> "Не удалось обновить правила. Работающие VPN-соединения сохранены."
                snapshot.optBoolean("catalogue_pending") -> "VPN работает. Повторяем загрузку списка приложений."
                else -> NativeNotifications.coverageText(lockdown, snapshot.optString("traffic_mode", "selective"))
            }

            if (lastText != text) {
                val n = notification(text)
                if (!current()) return
                try {
                    manager.notify(1, n)
                    lastText = text
                } catch (_: SecurityException) {
                    // A permission change must not prevent skipping opted-out events.
                }
            }
            if (snapshot.optBoolean("catalogue_pending") && snapshot.getBoolean("vpn_enabled") &&
                    !snapshot.optBoolean("power_transition") && current()) {
                NativeNotifications.show(this, NativeNotifications.Notice.CATALOGUE, ::current)
            }
            val events = snapshot.optJSONArray("events") ?: return
            for (i in 0 until events.length()) {
                val event = events.getJSONObject(i)
                val id = event.getLong("id")
                if (id <= lastEvent) continue
                val kind = event.getString("kind")
                // Late delivery must never claim recovery while protection is
                // blocked, or ask for login after reauthentication.
                val relevant = !snapshot.optBoolean("power_transition") && snapshot.getBoolean("vpn_enabled") &&
                    (kind == "revoked") == (status == "auth_required") &&
                    (kind != "recovered" || status == "ready" && !snapshot.getBoolean("protection_blocked"))
                val notice = NativeNotifications.event(kind)
                if (relevant && notice != null && (!current() || !NativeNotifications.show(this, notice, ::current))) return
                lastEvent = id
            }
        } catch (_: Exception) {
            // Fixed delay must survive transient Android/JNI failures. Never log the payload.
            if (!destroyed) android.util.Log.w("LineVPN", "Notification update failed")
        }
    }

    override fun onCreate() {
        super.onCreate()
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel("protection", "Состояние защиты", NotificationManager.IMPORTANCE_LOW))
        manager.createNotificationChannel(NotificationChannel("events", "Сбои и предложения", NotificationManager.IMPORTANCE_DEFAULT))
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addAction(Intent.ACTION_PACKAGE_CHANGED)
            addDataScheme("package")
        }
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(packagesChanged, filter, Context.RECEIVER_NOT_EXPORTED)
        else registerReceiver(packagesChanged, filter)
    }
    private fun notification(text: String): Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Builder(this, "protection").setSmallIcon(R.drawable.ic_line).setContentTitle("Сеть").setContentText(text).setVisibility(Notification.VISIBILITY_PRIVATE).setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true).build()
    }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (destroyed) return START_NOT_STICKY
        if (monitoring == null) {
            val n = notification("Запускаем службу. Проверяем состояние VPN.")
            if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE) else startForeground(1, n)
        } else if (intent?.action != ACTION_CONSENT) return START_STICKY
        if (starting) return START_STICKY
        starting = true
        worker.execute {
            if (destroyed) return@execute
            try {
                Mobile.start(filesDir.absolutePath, platformProtector(object : Protector {
                    override fun checkDisable() {
                        if (isLockdownEnabled) throw IllegalStateException("Сначала отключите «Блокировать соединения без VPN» в системных настройках VPN. Android иначе заблокирует интернет.")
                    }
                    override fun installedApplication(packageName: String): String = applicationResolver.selected(packageName)?.toString() ?: ""
                    override fun installedApplications(): String = applicationResolver.installed().toString()
                    override fun openTunnel(all: Boolean, applications: String): Long {
                        return synchronized(tunnelLock) {
                            if (destroyed) throw IllegalStateException("VPN service stopped")
                            val builder = Builder().setSession("Сеть").setMtu(1400)
                                .addAddress("172.29.255.1", 30).addAddress("fd04:6c69:6e65:ffff::1", 126)
                                .addRoute("0.0.0.0", 0).addRoute("::", 0).addDnsServer("172.29.255.2")
                                .setBlocking(true)
                            applicationResolver.applyScope(builder, all, applications)
                            check(!destroyed) { "VPN service stopped" }
                            val descriptor = builder.establish() ?: return@synchronized -1L
                            // Keep the interface alive if Go fails to start its packet stack.
                            // Only explicit off (without lockdown) releases the retained FD.
                            val previous = retainedTunnel
                            retainedTunnel = descriptor
                            try { previous?.close() } catch (_: Exception) {
                                android.util.Log.w("LineVPN", "Previous tunnel descriptor close failed")
                            }
                            // establish() has already replaced the old interface.
                            // Duplication failure must retain the NEW interface too.
                            ParcelFileDescriptor.dup(descriptor.fileDescriptor).use {
                                check(it.fd > 0) { "Android не выдал дескриптор VPN" }
                                it.detachFd().toLong()
                            }
                        }
                    }
                    override fun closeTunnel() { releaseTunnel() }
                    override fun waitTunnelReady(name: String) {
                        val connectivity = getSystemService(ConnectivityManager::class.java)
                        val ready = CountDownLatch(1)
                        val callback = object : ConnectivityManager.NetworkCallback() {
                            override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
                                // Android sends this after onAvailable, when routes/UID
                                // ranges are ready. Never poll stale synchronous getters
                                // here, or accept a callback from the previous interface.
                                if (properties.interfaceName == name) ready.countDown()
                            }
                        }
                        val request = NetworkRequest.Builder()
                            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                            .addTransportType(NetworkCapabilities.TRANSPORT_VPN).build()
                        // onRevoke may arrive on a Binder thread. A shutdown
                        // wakeup is cancellation, never evidence of readiness.
                        waiting.set(ready)
                        try {
                            check(!destroyed) { "VPN service stopped" }
                            connectivity.registerNetworkCallback(request, callback)
                            try {
                                check(ready.await(10, TimeUnit.SECONDS) && !destroyed) {
                                    "Android не подтвердил применение VPN-сети; разрешение не сохранено"
                                }
                            } finally { connectivity.unregisterNetworkCallback(callback) }
                        } finally { waiting.compareAndSet(ready, null) }
                    }
                    override fun deviceName(): String {
                        val model = Build.MODEL?.trim().orEmpty()
                        if (model.isBlank() || model.equals("unknown", true)) return ""
                        val manufacturer = Build.MANUFACTURER?.trim().orEmpty()
                        return if (manufacturer.isBlank() || manufacturer.equals("unknown", true) || model.startsWith(manufacturer, true)) model else "$manufacturer $model"
                    }
                    override fun protect(fd: Long): Boolean = !destroyed && this@LineVpnService.protect(fd.toInt())
                    override fun resolveApplication(network: String, source: String, sourcePort: Long, destination: String, destinationPort: Long): String = applicationResolver.resolve(network, source, sourcePort, destination, destinationPort)
                }))
            } catch (_: Exception) {
                // The same Go worker recovers failures before and after the
                // control server starts. Never schedule a second service.
                if (!destroyed) android.util.Log.w("LineVPN", "Native service startup pending")
            } finally {
                if (!destroyed) main.post { starting = false }
            }
            // The first scheduled poll runs immediately. Refresh consent
            // changes on an existing service without starting a second poller.
            if (!destroyed && lastVersion != 0L) monitor()
        }
        if (monitoring == null) {
            monitoring = worker.scheduleWithFixedDelay(::monitor, 0, 5, TimeUnit.SECONDS)
        }
        return START_STICKY
    }

    private fun cancelWait() {
        destroyed = true
        waiting.get()?.countDown()
    }

    // Only the main looper schedules cleanup. It does not enter Go or wait
    // for Builder.establish, a package scan, or a retained descriptor.
    private fun shutdown() {
        if (cleanupQueued) return
        cleanupQueued = true
        main.removeCallbacksAndMessages(null)
        monitoring?.cancel(false)
        ControlUI.publish("")
        worker.execute {
            try { Mobile.stop() } finally { releaseTunnel() }
            NativeNotifications.clear(getSystemService(NotificationManager::class.java))
            if (revoked) NativeNotifications.show(applicationContext, NativeNotifications.Notice.PERMISSION)
        }
    }

    override fun onRevoke() {
        revoked = true
        cancelWait()
        main.postAtFrontOfQueue {
            shutdown()
            stopSelf()
        }
    }
    override fun onDestroy() {
        cancelWait()
        shutdown()
        unregisterReceiver(packagesChanged)
        super.onDestroy()
    }
}

object NativeNotifications {
    fun coverageText(lockdown: Boolean, mode: String): String = when {
        !lockdown -> "VPN работает. Защита при остановке зависит от системной блокировки Android."
        mode == "selective" -> "Android блокирует интернет у приложений вне VPN. Проверьте системную блокировку без VPN."
        else -> "VPN работает. При сбое защищённые соединения блокируются."
    }

    fun clear(manager: NotificationManager) {
        for (id in 2..4) manager.cancel(id)
    }

    enum class Notice(val key: String, val title: String, val body: String, val id: Int = 2, val minutes: Long = 15) {
        OUTAGE("outage", "Сбой VPN", "Откройте приложение и проверьте состояние подключения."),
        RECOVERED("recovered", "Соединение восстановлено", "Проверьте текущее состояние VPN в приложении.", minutes = 1),
        SUGGESTION("suggestion", "Нет ответа напрямую", "Откройте приложение, чтобы проверить правила VPN.", 3, 5),
        APPLICATION("application", "Новое приложение", "Откройте настройки приложений и выберите режим VPN.", 4, 5),
        REVOKED("revoked", "Доступ к VPN отозван или истёк", "Откройте приложение и войдите снова."),
        PERMISSION("permission", "Разрешение VPN отозвано", "Откройте приложение и подтвердите подключение в Android."),
        CATALOGUE("catalogue", "Сбой обновления списка приложений", "Повторяем обновление автоматически.")
    }

    fun event(kind: String): Notice? = when (kind) {
        "outage" -> Notice.OUTAGE
        "recovered" -> Notice.RECOVERED
        "suggestion" -> Notice.SUGGESTION
        "application" -> Notice.APPLICATION
        "revoked" -> Notice.REVOKED
        else -> null
    }

    fun show(context: Context, notice: Notice, current: () -> Boolean = { true }): Boolean {
        val prefs = context.getSharedPreferences("notices", 0)
        val now = System.currentTimeMillis()
        if (now - prefs.getLong(notice.key, 0) in 0L until notice.minutes * 60_000) return true
        val manager = context.getSystemService(NotificationManager::class.java)
        // Respect explicit opt-out. Re-enabling notifications must not replay
        // old alerts. The authenticated timeline remains available.
        if (!manager.areNotificationsEnabled() || manager.getNotificationChannel("events")?.importance == NotificationManager.IMPORTANCE_NONE) return true
        val open = PendingIntent.getActivity(context, 0, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = Notification.Builder(context, "events").setSmallIcon(R.drawable.ic_line)
            .setContentTitle(notice.title).setContentText(notice.body)
            .setStyle(Notification.BigTextStyle().bigText(notice.body))
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setContentIntent(open).setAutoCancel(true).build()
        if (!current()) return false
        try { manager.notify(notice.id, n) }
        catch (_: SecurityException) { return false }
        prefs.edit().putLong(notice.key, now).apply()
        return true
    }
}
