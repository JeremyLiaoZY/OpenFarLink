package link.openfar.android

import org.json.JSONArray
import org.json.JSONObject

/** `ofl-api` 的 `Status` 中界面用到的部分。 */
data class Status(
    val name: String,
    val fingerprint: String,
    val networks: List<NetworkInfo>,
    val joins: List<PendingJoin>,
    val pairing: Pairing?,
    val notices: List<String>,
) {
    /** 已连接的其他设备，同一台设备在多个网络中只计一次。 */
    val connected get() = networks.flatMap { it.others }.filter { it.route != null }.distinctBy { it.id }.size
}

data class NetworkInfo(
    val id: String,
    val name: String,
    val range: String,
    val standing: String,
    val members: List<Device>,
) {
    val me get() = members.find { it.me }
    val others get() = members.filter { !it.me }
}

data class Device(
    val id: String,
    val name: String,
    val fingerprint: String,
    val ipv4: String?,
    val ipv6: String,
    val subnets: List<String>,
    val me: Boolean,
    val admin: Boolean,
    val route: Route?,
    val rtt: Double?,
    val reasonCode: String?,
    val reason: String?,
) {
    val title get() = name.ifEmpty { t("设备 {0}", id.take(8)) }
}

data class Route(val kind: String, val detail: String) {
    val direct get() = kind == "direct"
}

data class PendingJoin(val network: String, val name: String, val error: String?)

data class Pairing(val state: String, val detail: String)

data class NodeSettings(val deviceName: String, val usePublicNodes: Boolean, val relayMode: String)

fun parseStatus(o: JSONObject) = Status(
    name = o.getString("name"),
    fingerprint = o.getString("fingerprint"),
    networks = o.getJSONArray("networks").objects().map { n ->
        NetworkInfo(
            id = n.getString("id"),
            name = n.getString("name"),
            range = n.getString("range"),
            standing = n.getString("standing"),
            // 不显示证书过期或暂停的设备，它们没有名称和地址。已连接的在前
            members = n.getJSONArray("members").objects()
                .filter { it.getString("standing") in ACTIVE }.map(::parseDevice)
                .sortedWith(compareBy({ it.route == null }, { it.name.lowercase() }, { it.id })),
        )
    },
    joins = o.getJSONArray("joins").objects().map {
        PendingJoin(it.getString("network"), it.getString("name"), it.text("error"))
    },
    pairing = o.optJSONObject("pairing")?.let { Pairing(it.getString("state"), it.getString("detail")) },
    notices = o.getJSONArray("notices").strings(),
)

private val ACTIVE = setOf("member", "provisional")

private fun parseDevice(m: JSONObject) = Device(
    id = m.getString("id"),
    name = m.getString("name"),
    fingerprint = m.getString("fingerprint"),
    ipv4 = m.text("ipv4"),
    ipv6 = m.getString("ipv6"),
    // 与其他网段重叠而未生效的不能访问
    subnets = m.getJSONArray("subnets").strings() - m.getJSONArray("inactive_subnets").strings().toSet(),
    me = m.getBoolean("me"),
    admin = m.getBoolean("admin"),
    route = m.optJSONObject("route")?.let { Route(it.getString("kind"), it.getString("detail")) },
    rtt = if (m.isNull("rtt_ms")) null else m.getDouble("rtt_ms"),
    reasonCode = m.text("reason_code"),
    reason = m.text("reason"),
)

fun parseSettings(o: JSONObject) = o.getJSONObject("settings").let {
    NodeSettings(it.getString("device_name"), it.getBoolean("use_public_nodes"), it.getString("relay_mode"))
}

private fun JSONArray.objects() = (0 until length()).map { getJSONObject(it) }

private fun JSONArray.strings() = (0 until length()).map { getString(it) }

private fun JSONObject.text(key: String): String? = if (isNull(key)) null else getString(key)

/** 连接方式的说明，与桌面端一致。 */
fun routeText(r: Route) = when (r.kind) {
    "direct" -> t("直连 {0}", r.detail)
    "member" -> t("经同网络设备 {0} 转发", r.detail)
    "node" -> t("经节点 {0} 转发", r.detail)
    "tcp" -> t("经 TCP 连接 {0}", r.detail)
    else -> r.detail
}

private val REASONS = mapOf(
    "NO_NODE" to "没有可达的节点。请检查手机网络，确认没有封锁 UDP",
    "PEER_NOT_FOUND" to "对方离线，或双方没有共同的节点",
    "BOTH_NAT_HARD" to "双方的 NAT 都难以打洞。可在任意一方开启 IPv6 或路由器 UPnP，或开启转发",
    "PROBE_TIMEOUT" to "探测没有回应，请检查双方的防火墙是否允许 UDP",
    "NO_RELAY" to "没有可用的转发者。可在自己的公网设备上开启转发",
    "RELAY_DISABLED" to "网络策略或本机设置禁止转发",
    "CERT_EXPIRED" to "成员证书已过期。请让管理员恢复该设备，并检查系统时间",
    "NOT_MEMBER" to "对方或本机已不是网络成员，请联系管理员",
    "PEER_LEFT" to "对方已自行退出网络，可由管理员移除",
    "AUTH_FAILED" to "对方的密钥与预期不符，可能有人冒充",
    "VERSION_MISMATCH" to "双方的协议版本不同，请升级",
)

fun reasonText(d: Device): String? = REASONS[d.reasonCode]?.let { t(it) } ?: d.reason?.let { Texts.backend(it) }

/** 10 位数字，其间可有空格和连字符。 */
fun isPairCode(text: String) =
    text.trim().all { it in '0'..'9' || it == ' ' || it == '-' } && text.count { it in '0'..'9' } == 10

fun isInvite(text: String) = text.trim().startsWith("openfarlink://join#")
