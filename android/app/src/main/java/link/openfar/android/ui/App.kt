package link.openfar.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import link.openfar.android.Status
import link.openfar.android.Texts
import link.openfar.android.parseStatus
import org.json.JSONObject

/** 界面需要系统和节点完成的操作。 */
interface Host {
    val version: String
    fun turnOn()
    fun turnOff()

    /** 一条 `ofl-api` 请求。节点未启动时返回错误。 */
    suspend fun request(cmd: String, vararg args: Pair<String, Any?>): JSONObject
    fun scan()
    fun copy(text: String)
    fun batteryExempt(): Boolean
    fun askBattery()
    fun openAppInfo()
    fun openVpnSettings()
    fun openWebsite()
    fun shareLog()
}

/** 返回失败原因，成功时为 null。 */
suspend fun Host.run(cmd: String, vararg args: Pair<String, Any?>): String? {
    val reply = request(cmd, *args)
    return if (reply.optString("result") == "error") Texts.backend(reply.optString("message")) else null
}

/**
 * 页面以文字表示，便于保存：`home`、`join`、`settings`、`licenses`、`network/<网络>`、
 * `device/<网络>/<设备>`。
 */
@Composable
fun App(
    host: Host,
    running: Boolean,
    error: String?,
    lockdown: Boolean,
    invite: String?,
    onInviteUsed: () -> Unit,
) {
    var page by rememberSaveable { mutableStateOf("home") }
    var status by remember { mutableStateOf<Status?>(null) }
    var exempt by remember { mutableStateOf(host.batteryExempt()) }
    var failure by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    val lifecycle = LocalLifecycleOwner.current.lifecycle

    // 只在界面可见时刷新
    LaunchedEffect(running) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                exempt = host.batteryExempt()
                status = if (running) {
                    host.request("status").takeIf { it.optString("result") == "status" }?.let(::parseStatus)
                } else {
                    null
                }
                delay(1000)
            }
        }
    }
    LaunchedEffect(invite) { if (invite != null) page = "join" }

    val back = { page = if (page == "licenses") "settings" else "home" }
    BackHandler(page != "home", back)

    fun send(cmd: String, vararg args: Pair<String, Any?>) {
        scope.launch { failure = host.run(cmd, *args) }
    }

    Theme {
        val parts = page.split('/')
        val network = status?.networks?.find { it.id == parts.getOrNull(1) }
        val device = network?.members?.find { it.id == parts.getOrNull(2) }
        when {
            page == "join" -> JoinPage(host, running, invite, onInviteUsed, back)
            page == "settings" -> SettingsPage(host, running, status, exempt, { page = "licenses" }, back)
            page == "licenses" -> LicensesPage(host, back)
            parts[0] == "device" && device != null -> DevicePage(host, network, device, back)
            parts[0] == "network" && network != null -> NetworkPage(host, network, back) {
                send("leave", "network" to network.id)
                back()
            }
            else -> HomePage(
                host,
                running,
                failure ?: error,
                lockdown,
                exempt,
                status,
                go = {
                    failure = null
                    page = it
                },
                send = ::send,
            )
        }
    }
}
