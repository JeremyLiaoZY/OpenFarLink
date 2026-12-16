package link.openfar.android.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import link.openfar.android.Device
import link.openfar.android.NetworkInfo
import link.openfar.android.R
import link.openfar.android.Status
import link.openfar.android.Texts
import link.openfar.android.reasonText
import link.openfar.android.t

@Composable
fun HomePage(
    host: Host,
    running: Boolean,
    error: String?,
    lockdown: Boolean,
    exempt: Boolean,
    status: Status?,
    go: (String) -> Unit,
    send: (String, Array<out Pair<String, Any?>>) -> Unit,
) {
    Page({ Header(host, running, status?.connected ?: 0, go) }) {
        if (error != null) Notice(error, bad = true)
        if (lockdown) {
            Notice(t("系统开启了“屏蔽未使用 VPN 的连接”，其他应用会无法上网。请在系统的 VPN 设置中关闭这一项。")) {
                TextButton(host::openVpnSettings) { Text(t("打开 VPN 设置")) }
            }
        }
        if (!running) {
            Text(
                t("打开上方的开关后，这台手机就能和同一网络中的其他设备互相访问，不影响正常上网。"),
                Modifier.padding(4.dp),
                MaterialTheme.colorScheme.onSurfaceVariant,
            )
            return@Page
        }
        if (!exempt) {
            Notice(t("系统的电池优化会在锁屏后切断连接，其他设备将访问不到这台手机。")) {
                TextButton(host::askBattery) { Text(t("允许后台运行")) }
            }
        }
        if (status == null) return@Page
        Pending(host, status, send)
        status.notices.forEach { Notice(Texts.backend(it)) }
        for (n in status.networks) NetworkSection(n, go)
        if (status.networks.isEmpty() && status.joins.isEmpty()) {
            Column(Modifier.padding(4.dp), Arrangement.spacedBy(12.dp)) {
                Text(t("还没有网络"), fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.titleMedium)
                Text(t(HOW_TO_JOIN), color = MaterialTheme.colorScheme.onSurfaceVariant)
                Button({ go("join") }) { Text(t("加入网络")) }
            }
        }
    }
}

const val HOW_TO_JOIN = "在电脑上的 OpenFarLink 中选择“邀请设备”，然后用手机扫描二维码，或输入 10 位短码。"

@Composable
private fun Header(host: Host, running: Boolean, connected: Int, go: (String) -> Unit) {
    Row(
        Modifier.fillMaxWidth().padding(start = 20.dp, end = 4.dp, top = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text("OpenFarLink", Modifier.weight(1f), palette.onHeader, fontWeight = FontWeight.SemiBold)
        HeaderButton(R.drawable.ic_add, t("加入网络")) { go("join") }
        HeaderButton(R.drawable.ic_settings, t("设置")) { go("settings") }
    }
    Row(
        Modifier.fillMaxWidth().padding(start = 20.dp, end = 20.dp, top = 8.dp, bottom = 24.dp),
        Arrangement.spacedBy(16.dp),
        Alignment.CenterVertically,
    ) {
        Link(running, connected > 0)
        Text(
            when {
                !running -> t("已断开")
                connected == 0 -> t("没有已连接的设备")
                else -> t("已连接 {0} 台设备", connected)
            },
            Modifier.weight(1f),
            palette.onHeader,
            style = MaterialTheme.typography.titleLarge,
        )
        val label = t("连接开关")
        Switch(
            running,
            { if (it) host.turnOn() else host.turnOff() },
            Modifier.semantics { contentDescription = label },
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color.White,
                checkedTrackColor = Color(0xFF1D8A4E),
                uncheckedThumbColor = palette.headerMuted,
                uncheckedTrackColor = palette.header,
                uncheckedBorderColor = palette.headerMuted,
            ),
        )
    }
}

/** 应用的图标：两台设备之间的连线，有设备连接时才接通。 */
@Composable
private fun Link(running: Boolean, connected: Boolean) {
    val color by animateColorAsState(
        if (connected) Color(0xFF4CC47F) else if (running) Color(0xFF8DB0FF) else palette.headerMuted,
    )
    val reach by animateFloatAsState(if (connected) 1f else if (running) .5f else .2f)
    Canvas(Modifier.size(56.dp)) {
        val a = Offset(size.width * .18f, size.height * .74f)
        val b = Offset(size.width * .82f, size.height * .26f)
        val radius = size.width * .12f
        val width = size.width * .08f
        val along = (b - a) / (b - a).getDistance()
        val (from, to) = a + along * radius to b - along * radius
        val half = (to - from) / 2f * reach
        val cap = if (reach < 1f) StrokeCap.Round else StrokeCap.Butt
        drawCircle(color, radius, a, style = Stroke(width))
        drawCircle(color, radius, b, style = Stroke(width))
        drawLine(color, from, from + half, width, cap)
        drawLine(color, to, to - half, width, cap)
    }
}

/** 等待批准的申请和配对。 */
@Composable
private fun Pending(host: Host, status: Status, send: (String, Array<out Pair<String, Any?>>) -> Unit) {
    for (j in status.joins) {
        val failed = j.error != null
        val text = j.error?.let { Texts.backend(it) }
            ?: t("请把本机指纹告诉管理员，核对一致后即可批准：\n{0}", status.fingerprint)
        val title = if (failed) t("未能加入“{0}”", j.name) else t("正在等待“{0}”的管理员批准", j.name)
        Notice(text, title, failed) {
            if (!failed) TextButton({ host.copy(status.fingerprint) }) { Text(t("复制指纹")) }
            TextButton({ send("cancel-join", arrayOf("network" to j.network)) }) {
                Text(if (failed) t("知道了") else t("取消申请"))
            }
        }
    }
    when (status.pairing?.state) {
        "waiting" -> Notice(t("两台设备需在同一局域网中，或都能连接公共节点。"), t("正在寻找显示短码的设备……")) {
            TextButton({ send("pair-cancel", emptyArray()) }) { Text(t("取消")) }
        }
        "failed" -> Notice(Texts.backend(status.pairing.detail), t("未能用短码加入"), true) {
            TextButton({ send("pair-cancel", emptyArray()) }) { Text(t("知道了")) }
        }
    }
}

@Composable
private fun NetworkSection(n: NetworkInfo, go: (String) -> Unit) {
    Column(Modifier.fillMaxWidth(), Arrangement.spacedBy(8.dp)) {
        Row(
            Modifier.fillMaxWidth().clickable { go("network/${n.id}") }.heightIn(min = 48.dp).padding(end = 16.dp),
            Arrangement.spacedBy(8.dp),
            Alignment.CenterVertically,
        ) {
            Text(
                n.name,
                Modifier.weight(1f).padding(start = 4.dp),
                fontWeight = FontWeight.SemiBold,
                style = MaterialTheme.typography.titleMedium,
            )
            NextIcon()
        }
        standingText(n.standing)?.let { Notice(it, bad = true) }
        if (n.others.isNotEmpty()) {
            Panel(n.others.map { d -> { DeviceLine(d) { go("device/${n.id}/${d.id}") } } })
        } else if (n.standing == "member") {
            Text(
                t("网络中还没有其他设备"),
                Modifier.padding(horizontal = 4.dp),
                MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun DeviceLine(d: Device, onClick: () -> Unit) {
    val address = d.ipv4 ?: d.ipv6
    Line(
        d.title,
        if (d.route == null) reasonText(d) ?: t("未连接") else address,
        lead = { Dot(routeColor(d)) },
        onClick = onClick,
    ) {
        if (d.route == null) return@Line
        Column(horizontalAlignment = Alignment.End) {
            Text(
                if (d.route.direct) t("直连") else t("转发"),
                color = routeColor(d),
                style = MaterialTheme.typography.bodyMedium,
            )
            d.rtt?.let {
                Text(
                    rttText(it),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
    }
}

@Composable
fun routeColor(d: Device) = when {
    d.route == null -> palette.idle
    d.route.direct -> palette.ok
    else -> palette.warn
}

fun rttText(ms: Double) = t("{0} 毫秒", (if (ms < 10) "%.1f" else "%.0f").format(ms))

fun standingText(standing: String) = when (standing) {
    "member" -> null
    "revoked" -> t("本机已被移出这个网络。")
    "expired" -> t("本机在这个网络中的证书已过期。请让管理员恢复本机，并检查手机的时间。")
    "suspended" -> t("本机在这个网络中已被暂停，请联系管理员。")
    else -> t("正在获取网络信息……")
}
