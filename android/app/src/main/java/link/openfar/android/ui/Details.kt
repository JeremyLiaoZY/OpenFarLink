package link.openfar.android.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import link.openfar.android.Device
import link.openfar.android.NetworkInfo
import link.openfar.android.reasonText
import link.openfar.android.routeText
import link.openfar.android.t

@Composable
fun DevicePage(host: Host, n: NetworkInfo, d: Device, back: () -> Unit) {
    Page({ TitleBar(d.title, back) }) {
        Panel(listOf {
            val state = d.route?.let(::routeText) ?: t("未连接")
            Line(state, if (d.route == null) reasonText(d) else null, lead = { Dot(routeColor(d)) }) {
                d.rtt?.let { Text(rttText(it)) }
            }
        })
        SectionTitle(t("地址"))
        Panel(buildList {
            if (d.ipv4 != null) add { CopyLine(t("虚拟 IPv4"), d.ipv4, host) }
            add { CopyLine(t("虚拟 IPv6"), d.ipv6, host) }
        })
        if (d.subnets.isNotEmpty()) {
            SectionTitle(t("共享的局域网"))
            Panel(d.subnets.map { s -> { CopyLine(t("连接后可直接访问其中的设备"), s, host) } })
        }
        SectionTitle(t("身份"))
        Panel(buildList {
            add { Line(t("网络"), n.name) }
            if (d.admin) add { Line(t("管理员"), t("可以邀请和移除设备")) }
            add { CopyLine(t("指纹"), d.fingerprint, host) }
        })
    }
}

@Composable
fun NetworkPage(host: Host, n: NetworkInfo, back: () -> Unit, leave: () -> Unit) {
    var asking by remember { mutableStateOf(false) }
    Page({ TitleBar(n.name, back) }) {
        standingText(n.standing)?.let { Notice(it, bad = true) }
        val me = n.me
        if (me != null) {
            SectionTitle(t("本机在这个网络中"))
            Panel(buildList {
                add { Line(t("设备名"), me.title) }
                if (me.ipv4 != null) add { CopyLine(t("虚拟 IPv4"), me.ipv4, host) }
                add { CopyLine(t("虚拟 IPv6"), me.ipv6, host) }
            })
        }
        SectionTitle(t("网络"))
        Panel(listOf(
            { Line(t("网段"), n.range) },
            {
                Line(
                    t("退出网络"),
                    t("本机将断开与该网络所有设备的连接，之后需要重新邀请才能加入。"),
                    titleColor = MaterialTheme.colorScheme.error,
                    onClick = { asking = true },
                )
            },
        ))
    }
    if (asking) {
        Confirm(
            t("退出网络"),
            t("退出“{0}”？之后需要重新邀请才能加入。", n.name),
            t("退出网络"),
            { asking = false },
            leave,
        )
    }
}
