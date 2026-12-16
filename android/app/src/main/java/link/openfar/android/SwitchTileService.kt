package link.openfar.android

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.launch

/** 快捷设置面板中的开关。 */
class SwitchTileService : TileService() {
    private val scope = MainScope()
    private var job: Job? = null

    override fun onStartListening() {
        job = scope.launch {
            OflVpnService.running.collect { on ->
                val tile = qsTile ?: return@collect
                tile.state = if (on) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
                tile.updateTile()
            }
        }
    }

    override fun onStopListening() {
        job?.cancel()
    }

    override fun onClick() {
        if (OflVpnService.running.value) {
            OflVpnService.stop(this)
        } else if (VpnService.prepare(this) != null || !startVpn()) {
            openApp()
        }
    }

    /** 系统可能不允许在后台启动服务，此时改为打开应用。 */
    private fun startVpn() = runCatching { OflVpnService.start(this) }.isSuccess

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java)
            .setAction(MainActivity.ACTION_TURN_ON)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 2, intent, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}
