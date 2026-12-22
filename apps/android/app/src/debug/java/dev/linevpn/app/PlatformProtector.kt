package dev.linevpn.app

import mobile.Protector

// Only the in-process instrumentation fixture installs a probe. No IPC,
// Intent extras, or persistent settings can change these callbacks.
internal abstract class StartupProbe {
    companion object {
        @Volatile @JvmField var active: StartupProbe? = null
    }

    @Throws(Exception::class) abstract fun inventory(real: String): String
    @Throws(Exception::class) abstract fun afterReady()
}

internal fun platformProtector(delegate: Protector): Protector {
    if (StartupProbe.active == null) return delegate
    return object : Protector by delegate {
        override fun installedApplications(): String {
            val real = delegate.installedApplications()
            return StartupProbe.active?.inventory(real) ?: real
        }

        override fun waitTunnelReady(name: String) {
            delegate.waitTunnelReady(name)
            StartupProbe.active?.afterReady()
        }
    }
}
