package link.openfar.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.net.wifi.WifiManager
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.system.OsConstants
import android.util.Log
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONObject

/** 持有节点和虚拟网卡。界面退出后继续运行。 */
class OflVpnService : VpnService() {
    companion object {
        private const val TAG = "OpenFarLink"
        private const val CHANNEL = "running"
        private const val ACTION_STOP = "link.openfar.android.STOP"

        val running = MutableStateFlow(false)
        val error = MutableStateFlow<String?>(null)

        /** 系统开启了“屏蔽未使用 VPN 的连接”，其他应用会无法上网。 */
        val lockdown = MutableStateFlow(false)

        private fun preferences(context: Context) = context.getSharedPreferences("app", MODE_PRIVATE)

        /** 用户上次的选择，用于升级等原因停止后恢复。 */
        fun wanted(context: Context) = preferences(context).getBoolean("wanted", false)

        private fun setWanted(context: Context, on: Boolean) =
            preferences(context).edit().putBoolean("wanted", on).apply()

        fun start(context: Context) {
            context.startForegroundService(Intent(context, OflVpnService::class.java))
        }

        fun stop(context: Context) {
            context.startService(Intent(context, OflVpnService::class.java).setAction(ACTION_STOP))
        }

        /** 对 Rust 的调用都在此线程上依次进行。服务重建时也不会与上一次的停止交错。 */
        private val worker = Executors.newSingleThreadScheduledExecutor()

        /** 不参与备份和换机迁移。 */
        fun stateDir(context: Context) = File(context.noBackupFilesDir, "ofl")
    }

    private var tunTask: ScheduledFuture<*>? = null
    private var networkTask: ScheduledFuture<*>? = null
    private var statusTask: ScheduledFuture<*>? = null
    private var tunConfig = ""
    @Volatile private var connected = 0
    @Volatile private var active = false
    private val release = mutableListOf<() -> Unit>()

    override fun onCreate() {
        super.onCreate()
        Texts.load(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            setWanted(this, false)
            shutDown()
            return START_NOT_STICKY
        }
        // 系统要求启动后数秒内显示通知。意图为空时是进程被结束后由系统拉起
        showNotification()
        if (!active) {
            if (prepare(this) != null) {
                error.value = t("没有 VPN 权限，请重新打开开关")
                stopSelf()
                return START_NOT_STICKY
            }
            active = true
            error.value = null
            running.value = true
            setWanted(this, true)
            hold()
            worker.execute(::startCore)
        }
        return START_STICKY
    }

    /** 用户开启了其他 VPN，或撤销了授权。不自动抢回。 */
    override fun onRevoke() {
        val reason = t("已被其他 VPN 取代，或 VPN 权限已撤销")
        error.value = reason
        setWanted(this, false)
        shutDown()
        val notification = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_status)
            .setContentTitle(t("OpenFarLink 已断开"))
            .setContentText(reason)
            .setContentIntent(openApp())
            .setAutoCancel(true)
            .build()
        getSystemService(NotificationManager::class.java).notify(2, notification)
    }

    override fun onDestroy() {
        shutDown()
        super.onDestroy()
    }

    /** 虚拟网卡存在时系统会一直绑定本服务，只调用 stopSelf 不会销毁，须先停止节点。 */
    private fun shutDown() {
        if (active) {
            active = false
            running.value = false
            lockdown.value = false
            statusTask?.cancel(false)
            release.forEach { it() }
            release.clear()
            worker.execute(Core::stop)
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
        stopSelf()
    }

    private fun startCore() {
        // 关闭后很快又打开时，系统可能沿用同一个服务
        tunConfig = ""
        connected = 0
        val name = Settings.Global.getString(contentResolver, Settings.Global.DEVICE_NAME) ?: Build.MODEL
        val failure = Core.start(stateDir(this).path, name) { scheduleTun() }
        if (failure != null) {
            error.value = Texts.backend(failure)
            mainExecutor.execute(::shutDown)
            return
        }
        applyTun()
        statusTask = worker.scheduleWithFixedDelay(::updateNotification, 2, 5, TimeUnit.SECONDS)
    }

    /** 合并短时间内的多次变化，避免频繁重建虚拟网卡。 */
    @Synchronized
    private fun scheduleTun() {
        if (!active) return
        tunTask?.cancel(false)
        tunTask = worker.schedule(::applyTun, 1, TimeUnit.SECONDS)
    }

    private fun applyTun() {
        if (!active) return
        val text = Core.tunConfig()
        if (text.isEmpty() || text == tunConfig) return
        val config = JSONObject(text)
        val addresses = config.getJSONArray("addresses")
        val failure = if (addresses.length() == 0) Core.setTun(-1) else establish(config)
        error.value = failure
        if (failure == null) tunConfig = text
    }

    private fun establish(config: JSONObject): String? {
        val builder = Builder()
            .setSession("OpenFarLink")
            .setMtu(config.getInt("mtu"))
            .setMetered(false)
            // 未配置的地址族默认会被拦截
            .allowFamily(OsConstants.AF_INET)
            .allowFamily(OsConstants.AF_INET6)
            // 节点自己的流量不能进入隧道，否则形成死循环
            .addDisallowedApplication(packageName)
            .setConfigureIntent(openApp())
        val addresses = config.getJSONArray("addresses")
        for (i in 0 until addresses.length()) {
            val ip = addresses.getString(i)
            builder.addAddress(ip, if (':' in ip) 128 else 32)
        }
        val routes = config.getJSONArray("routes")
        for (i in 0 until routes.length()) {
            val route = routes.getJSONObject(i)
            builder.addRoute(route.getString("ip"), route.getInt("prefix"))
        }
        return try {
            val tun = builder.establish() ?: return t("没有 VPN 权限，请重新打开开关")
            // Rust 换用新网卡后关闭旧的
            Core.setTun(tun.detachFd())
        } catch (e: Exception) {
            Log.e(TAG, "建立虚拟网卡失败", e)
            t("建立虚拟网卡失败：{0}", e.message)
        }
    }

    /** 锁屏后保持处理器和 Wi-Fi 工作，并监听网络变化。 */
    private fun hold() {
        val power = getSystemService(PowerManager::class.java)
        val wake = power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "OpenFarLink:node")
        wake.setReferenceCounted(false)
        wake.acquire()
        release += { wake.release() }

        val wifi = applicationContext.getSystemService(WifiManager::class.java)
        @Suppress("DEPRECATION")
        val wifiLock = wifi.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "OpenFarLink:wifi")
        wifiLock.setReferenceCounted(false)
        wifiLock.acquire()
        release += { wifiLock.release() }
        val multicast = wifi.createMulticastLock("OpenFarLink:lan")
        multicast.setReferenceCounted(false)
        multicast.acquire()
        release += { multicast.release() }

        val connectivity = getSystemService(ConnectivityManager::class.java)
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = scheduleNetworkChanged()
            override fun onLost(network: Network) = scheduleNetworkChanged()
            override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) =
                scheduleNetworkChanged()
        }
        connectivity.registerDefaultNetworkCallback(callback)
        release += { connectivity.unregisterNetworkCallback(callback) }
    }

    @Synchronized
    private fun scheduleNetworkChanged() {
        if (!active) return
        networkTask?.cancel(false)
        networkTask = worker.schedule(Core::networkChanged, 500, TimeUnit.MILLISECONDS)
    }

    private fun openApp(): PendingIntent =
        PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)

    private fun showNotification() {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, t("运行状态"), NotificationManager.IMPORTANCE_LOW),
        )
        val notification = notification()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(1, notification)
        }
    }

    /** 在通知中显示已连接的设备数，只在变化时更新。 */
    private fun updateNotification() {
        if (!active) return
        lockdown.value = isLockdownEnabled
        val reply = Core.request("status")
        if (reply.optString("result") != "status") return
        val count = parseStatus(reply).connected
        if (count == connected) return
        connected = count
        // 停止后不能再显示
        mainExecutor.execute {
            if (active) getSystemService(NotificationManager::class.java).notify(1, notification())
        }
    }

    private fun notification(): Notification {
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, OflVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_status)
            .setContentTitle(t("OpenFarLink 正在运行"))
            .setContentText(if (connected == 0) t("没有已连接的设备") else t("已连接 {0} 台设备", connected))
            .setContentIntent(openApp())
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(Notification.Action.Builder(null, t("断开"), stop).build())
            .build()
    }
}
