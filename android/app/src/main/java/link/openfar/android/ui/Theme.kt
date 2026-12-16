package link.openfar.android.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

/** 颜色与桌面端 style.css 相同：顶部深色，内容浅色；直连绿、转发琥珀、离线灰。 */
@Immutable
class Palette(
    val ok: Color,
    val warn: Color,
    val warnSoft: Color,
    val idle: Color,
    val header: Color,
    val onHeader: Color = Color(0xFFE7EBF2),
    val headerMuted: Color = Color(0xFF8F9BB0),
)

private val light = Palette(
    ok = Color(0xFF1D8A4E),
    warn = Color(0xFFB26B00),
    warnSoft = Color(0xFFFFF6E5),
    idle = Color(0xFFA3ACB6),
    header = Color(0xFF1C2330),
)

private val dark = Palette(
    ok = Color(0xFF4CC47F),
    warn = Color(0xFFE7A73C),
    warnSoft = Color(0xFF2E2615),
    idle = Color(0xFF5D6672),
    header = Color(0xFF101318),
)

private val lightScheme = lightColorScheme(
    primary = Color(0xFF2D5BD7),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE8EEFC),
    onPrimaryContainer = Color(0xFF2D5BD7),
    secondaryContainer = Color(0xFFDCE5FA),
    onSecondaryContainer = Color(0xFF2D5BD7),
    background = Color(0xFFF2F4F7),
    onBackground = Color(0xFF1A2028),
    surface = Color.White,
    onSurface = Color(0xFF1A2028),
    onSurfaceVariant = Color(0xFF5F6974),
    surfaceContainerHigh = Color.White,
    surfaceContainerHighest = Color(0xFFE2E6EB),
    outline = Color(0xFF8A949F),
    outlineVariant = Color(0xFFE2E6EB),
    error = Color(0xFFC0362C),
)

private val darkScheme = darkColorScheme(
    primary = Color(0xFF7AA2FF),
    onPrimary = Color(0xFF0D1526),
    primaryContainer = Color(0xFF233150),
    onPrimaryContainer = Color(0xFF7AA2FF),
    secondaryContainer = Color(0xFF233150),
    onSecondaryContainer = Color(0xFF7AA2FF),
    background = Color(0xFF14171C),
    onBackground = Color(0xFFE6E9EE),
    surface = Color(0xFF1C2027),
    onSurface = Color(0xFFE6E9EE),
    onSurfaceVariant = Color(0xFF98A2AE),
    surfaceContainerHigh = Color(0xFF1C2027),
    surfaceContainerHighest = Color(0xFF2C323B),
    outline = Color(0xFF6C7683),
    outlineVariant = Color(0xFF2C323B),
    error = Color(0xFFF07A70),
)

private val LocalPalette = staticCompositionLocalOf { light }

val palette: Palette
    @Composable get() = LocalPalette.current

@Composable
fun Theme(content: @Composable () -> Unit) {
    val night = isSystemInDarkTheme()
    CompositionLocalProvider(LocalPalette provides if (night) dark else light) {
        MaterialTheme(if (night) darkScheme else lightScheme, content = content)
    }
}
