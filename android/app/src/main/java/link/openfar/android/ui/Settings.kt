package link.openfar.android.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import link.openfar.android.NodeSettings
import link.openfar.android.Status
import link.openfar.android.parseSettings
import link.openfar.android.t

private val RELAY = listOf(
    "any" to "任何可用的转发者",
    "members" to "只用自己网络中的设备",
    "none" to "不使用转发",
)

@Composable
fun SettingsPage(
    host: Host,
    running: Boolean,
    status: Status?,
    exempt: Boolean,
    openLicenses: () -> Unit,
    back: () -> Unit,
) {
    var settings by remember { mutableStateOf<NodeSettings?>(null) }
    var failure by remember { mutableStateOf<String?>(null) }
    var choosing by remember { mutableStateOf(false) }
    var sharing by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    suspend fun load() {
        settings = host.request("settings").takeIf { it.optString("result") == "settings" }?.let(::parseSettings)
    }
    LaunchedEffect(running) {
        settings = null
        while (running && settings == null) {
            load()
            if (settings == null) delay(500)
        }
    }

    fun set(key: String, value: String) {
        scope.launch {
            failure = host.run("set", "key" to key, "value" to value)
            load()
        }
    }

    Page({ TitleBar(t("设置"), back) }) {
        failure?.let { Notice(it, bad = true) }
        SectionTitle(t("保持运行"))
        Panel(listOf(
            {
                Line(
                    t("开机自动连接"),
                    t("在系统的 VPN 设置中，为 OpenFarLink 开启“始终开启的 VPN”。不要开启“屏蔽未使用 VPN 的连接”，否则其他应用无法上网。"),
                    onClick = host::openVpnSettings,
                ) { NextIcon() }
            },
            {
                Line(
                    t("忽略电池优化"),
                    if (exempt) t("已允许，锁屏后保持连接") else t("未允许，锁屏后可能断开"),
                    if (exempt) palette.ok else palette.warn,
                    onClick = if (exempt) null else host::askBattery,
                ) { if (!exempt) NextIcon() }
            },
            {
                Line(
                    t("系统的后台限制"),
                    t("一加、小米、华为等手机另有自己的限制。请在应用信息的耗电管理中，允许自启动和后台活动。"),
                    onClick = host::openAppInfo,
                ) { NextIcon() }
            },
        ))

        SectionTitle(t("连接"))
        val s = settings
        if (s == null) {
            Text(
                t("打开连接后可以修改。"),
                Modifier.padding(horizontal = 4.dp),
                MaterialTheme.colorScheme.onSurfaceVariant,
            )
        } else {
            Panel(listOf(
                {
                    Box(
                        Modifier.toggleable(s.usePublicNodes, role = Role.Switch) {
                            set("use-public-nodes", if (it) "on" else "off")
                        },
                    ) {
                        Line(
                            t("使用公共节点"),
                            t("借助其他用户的设备找到对方。关闭后，只使用网络自己的节点。"),
                        ) { Switch(s.usePublicNodes, null) }
                    }
                },
                {
                    val value = RELAY.find { it.first == s.relayMode }?.second
                    Line(t("无法直连时的转发"), value?.let { t(it) }, onClick = { choosing = true }) { NextIcon() }
                },
            ))
        }

        SectionTitle(t("关于"))
        Panel(buildList {
            if (status != null) add { CopyLine(t("本机指纹"), status.fingerprint, host) }
            add {
                Line(t("导出日志"), t("用于排查问题，其中含有 IP 地址。"), onClick = { sharing = true }) { NextIcon() }
            }
            add { Line(t("开源许可"), onClick = openLicenses) { NextIcon() } }
            add { Line(t("版本"), host.version) }
        })
        Text(
            t("卸载应用会删除本机的身份，重新安装后需要重新加入网络。"),
            Modifier.padding(horizontal = 4.dp),
            MaterialTheme.colorScheme.onSurfaceVariant,
            style = MaterialTheme.typography.bodyMedium,
        )
    }
    if (choosing) {
        ChooseRelay(settings?.relayMode, { choosing = false }) {
            choosing = false
            set("relay-mode", it)
        }
    }
    if (sharing) {
        Confirm(
            t("导出日志"),
            t("日志中含有本机和其他设备的 IP 地址，请只发给信任的人，不要公开。"),
            t("导出"),
            { sharing = false },
            host::shareLog,
        )
    }
}

@Composable
private fun ChooseRelay(current: String?, onDismiss: () -> Unit, onChoose: (String) -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(t("无法直连时的转发")) },
        text = {
            Column {
                Text(t("转发的数据是端到端加密的，转发者无法查看。"))
                for ((value, label) in RELAY) {
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .selectable(value == current, role = Role.RadioButton) { onChoose(value) }
                            .heightIn(min = 48.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(value == current, null)
                        Text(t(label), Modifier.padding(start = 12.dp))
                    }
                }
            }
        },
        confirmButton = { TextButton(onDismiss) { Text(t("取消")) } },
    )
}

private val COMPONENTS = listOf(
    "noq" to "MIT / Apache-2.0",
    "Tokio" to "MIT",
    "rustls" to "Apache-2.0 / ISC / MIT",
    "ring" to "Apache-2.0, ISC",
    "tun-rs" to "Apache-2.0",
    "portmapper, netwatch" to "MIT / Apache-2.0",
    "jni" to "MIT / Apache-2.0",
    "Serde" to "MIT / Apache-2.0",
    "Jetpack Compose, AndroidX" to "Apache-2.0",
    "Kotlin" to "Apache-2.0",
    "ZXing" to "Apache-2.0",
    "ZXing Android Embedded" to "Apache-2.0",
)

@Composable
fun LicensesPage(host: Host, back: () -> Unit) {
    Page({ TitleBar(t("开源许可"), back) }) {
        Panel(listOf { Line("OpenFarLink", "MIT / Apache-2.0", onClick = host::openWebsite) { NextIcon() } })
        SectionTitle(t("使用的主要组件"))
        Panel(COMPONENTS.map { (name, license) -> { Line(name, license) } })
        Text(
            t("完整的组件清单见源代码中的 Cargo.lock 和 android/app/build.gradle.kts。"),
            Modifier.padding(horizontal = 4.dp),
            MaterialTheme.colorScheme.onSurfaceVariant,
            style = MaterialTheme.typography.bodyMedium,
        )
    }
}
