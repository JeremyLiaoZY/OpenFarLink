package link.openfar.android.ui

import androidx.annotation.DrawableRes
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import link.openfar.android.R
import link.openfar.android.t

/** 深色的顶部和可滚动的内容。内容过宽时居中。 */
@Composable
fun Page(header: @Composable ColumnScope.() -> Unit, content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        val top = WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal)
        Column(Modifier.fillMaxWidth().background(palette.header).windowInsetsPadding(top), content = header)
        // 含输入法的高度
        val rest = WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal)
        Box(
            Modifier.fillMaxSize().windowInsetsPadding(rest).verticalScroll(rememberScrollState()),
            Alignment.TopCenter,
        ) {
            CompositionLocalProvider(LocalContentColor provides MaterialTheme.colorScheme.onBackground) {
                Column(
                    Modifier.widthIn(max = 640.dp).fillMaxWidth().padding(16.dp),
                    Arrangement.spacedBy(12.dp),
                    content = content,
                )
            }
        }
    }
}

@Composable
fun TitleBar(title: String, back: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 56.dp).padding(horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        HeaderButton(R.drawable.ic_back, t("返回"), back)
        Text(
            title,
            Modifier.padding(horizontal = 8.dp).semantics { heading() },
            palette.onHeader,
            style = MaterialTheme.typography.titleLarge,
        )
    }
}

@Composable
fun HeaderButton(@DrawableRes icon: Int, label: String, onClick: () -> Unit) {
    IconButton(onClick) { Icon(painterResource(icon), label, tint = palette.onHeader) }
}

@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    Text(
        text,
        modifier.padding(start = 4.dp, top = 8.dp).semantics { heading() },
        fontWeight = FontWeight.SemiBold,
        style = MaterialTheme.typography.titleMedium,
    )
}

/** 一组以细线分隔的行。 */
@Composable
fun Panel(rows: List<@Composable () -> Unit>) {
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).background(MaterialTheme.colorScheme.surface)) {
        rows.forEachIndexed { i, row ->
            if (i > 0) HorizontalDivider(Modifier.padding(start = 16.dp))
            row()
        }
    }
}

@Composable
fun Line(
    title: String,
    note: String? = null,
    noteColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    titleColor: Color = MaterialTheme.colorScheme.onSurface,
    lead: (@Composable () -> Unit)? = null,
    onClick: (() -> Unit)? = null,
    trail: @Composable RowScope.() -> Unit = {},
) {
    Row(
        Modifier
            .fillMaxWidth()
            .then(if (onClick == null) Modifier else Modifier.clickable(onClick = onClick))
            .heightIn(min = 56.dp)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        Arrangement.spacedBy(12.dp),
        Alignment.CenterVertically,
    ) {
        lead?.invoke()
        Column(Modifier.weight(1f), Arrangement.spacedBy(2.dp)) {
            Text(title, color = titleColor, style = MaterialTheme.typography.bodyLarge)
            if (note != null) Text(note, color = noteColor, style = MaterialTheme.typography.bodyMedium)
        }
        trail()
    }
}

/** 点击即复制的一项内容。 */
@Composable
fun CopyLine(label: String, value: String, host: Host) {
    Row(
        Modifier
            .fillMaxWidth()
            .clickable(onClickLabel = t("复制")) { host.copy(value) }
            .heightIn(min = 56.dp)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        Arrangement.spacedBy(12.dp),
        Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f), Arrangement.spacedBy(2.dp)) {
            Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
            Text(value, style = MaterialTheme.typography.bodyLarge)
        }
        SmallIcon(R.drawable.ic_copy)
    }
}

@Composable
private fun SmallIcon(@DrawableRes icon: Int) =
    Icon(painterResource(icon), null, Modifier.size(20.dp), MaterialTheme.colorScheme.onSurfaceVariant)

@Composable
fun NextIcon() = SmallIcon(R.drawable.ic_next)

@Composable
fun Dot(color: Color) = Box(Modifier.size(10.dp).clip(CircleShape).background(color))

/** 需要用户留意的事项。 */
@Composable
fun Notice(
    text: String,
    title: String? = null,
    bad: Boolean = false,
    actions: (@Composable RowScope.() -> Unit)? = null,
) {
    Column(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(palette.warnSoft)
            .padding(start = 16.dp, end = 16.dp, top = 12.dp, bottom = if (actions == null) 12.dp else 4.dp),
        Arrangement.spacedBy(4.dp),
    ) {
        if (title != null) Text(title, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyLarge)
        Text(
            text,
            color = if (bad) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyMedium,
        )
        if (actions != null) Row(Modifier.align(Alignment.End), content = actions)
    }
}

@Composable
fun Confirm(title: String, text: String, action: String, onDismiss: () -> Unit, onConfirm: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { Text(text) },
        confirmButton = {
            TextButton({
                onDismiss()
                onConfirm()
            }) { Text(action) }
        },
        dismissButton = { TextButton(onDismiss) { Text(t("取消")) } },
    )
}
