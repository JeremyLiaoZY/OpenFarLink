package link.openfar.android.ui

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import link.openfar.android.isInvite
import link.openfar.android.isPairCode
import link.openfar.android.parseSettings
import link.openfar.android.t

/** [invite] 来自链接或扫码，只填入输入框，由用户按下按钮后才加入。 */
@Composable
fun JoinPage(host: Host, running: Boolean, invite: String?, onInviteUsed: () -> Unit, back: () -> Unit) {
    var input by rememberSaveable { mutableStateOf("") }
    var name by rememberSaveable { mutableStateOf<String?>(null) }
    var failure by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(invite) {
        if (invite != null) {
            input = invite
            failure = null
            onInviteUsed()
        }
    }
    // 节点刚启动时还不能读取
    LaunchedEffect(running) {
        while (running && name == null) {
            val reply = host.request("settings")
            if (reply.optString("result") == "settings") name = parseSettings(reply).deviceName else delay(500)
        }
    }

    fun join() {
        busy = true
        scope.launch {
            val text = input.trim()
            failure = host.run("set", "key" to "device-name", "value" to name)
                ?: if (isPairCode(text)) host.run("pair-join", "code" to text) else host.run("join", "link" to text)
            busy = false
            if (failure == null) back()
        }
    }

    Page({ TitleBar(t("加入网络"), back) }) {
        if (!running) {
            Notice(t("需要先打开连接，才能加入网络。")) {
                TextButton(host::turnOn) { Text(t("打开连接")) }
            }
        }
        Text(t(HOW_TO_JOIN), color = MaterialTheme.colorScheme.onSurfaceVariant)
        FilledTonalButton(host::scan, Modifier.fillMaxWidth()) { Text(t("扫描二维码")) }
        OutlinedTextField(
            input,
            {
                input = it
                failure = null
            },
            Modifier.fillMaxWidth(),
            label = { Text(t("邀请链接或配对短码")) },
            isError = failure != null,
            supportingText = failure?.let { { Text(it) } },
            maxLines = 4,
        )
        OutlinedTextField(
            name.orEmpty(),
            { name = it },
            Modifier.fillMaxWidth(),
            enabled = name != null,
            label = { Text(t("本机名称")) },
            supportingText = { Text(t("其他设备会看到这个名称。加入后只能由管理员修改。")) },
            singleLine = true,
        )
        Button(
            ::join,
            Modifier.fillMaxWidth(),
            enabled = running && !busy && !name.isNullOrBlank() && (isPairCode(input) || isInvite(input)),
        ) { Text(t("加入网络")) }
    }
}
