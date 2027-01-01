package com.kpgc.timerroot

import android.content.Context
import android.content.ClipData
import android.content.ClipboardManager
import android.os.Build
import android.os.SystemClock
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.togetherWith
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.Alignment
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Locale
import kotlinx.coroutines.delay

/** Material 3 primary screen. The Java activity still owns the existing
 * Shizuku service and recovery workflows until they are migrated. */
object GalaxyHomeUi {
    interface Actions {
        fun root()
        fun stop()
        fun shizuku()
        fun prepare()
        fun samsung(enabled: Boolean)
        fun manager(packageName: String)
        fun susfs(enabled: Boolean)
        fun checkSusfs()
        fun activateSusfs()
        fun openSusfs()
        fun openManager()
        fun reboot()
        fun advanced()
        fun advancedAction(key: String, enabled: Boolean)
    }

    private data class Snapshot(
        val title: String = "Not connected",
        val subtitle: String = "Start Shizuku first",
        val log: String = "",
        val logTruncated: Boolean = false,
        val samsung: Boolean = true,
        val connected: Boolean = false,
        val profileReady: Boolean = false,
        val buildPending: Boolean = false,
        val autoRoot: Boolean = false,
        val galaxyBackend: Boolean = false,
        val managerPackage: String = GalaxyBackendPolicy.NEXT,
        val nextSummary: String = "",
        val spoofedSummary: String = "",
        val officialSummary: String = "",
        val externalSusfs: Boolean = false,
        val susfsEnabled: Boolean = false,
        val susfsChecked: Boolean = false,
        val susfsActive: Boolean = false,
        val susfsChecking: Boolean = false,
        val susfsActivating: Boolean = false,
        val ksuActive: Boolean = false,
        val runInProgress: Boolean = false,
        val prepareInProgress: Boolean = false,
        val runStage: String = "",
        val runPhase: String = "READY",
        val runReason: String = "",
        val deviceMode: String = "—",
        val deviceModel: String = "—",
        val deviceKernel: String = "—",
        val deviceProfile: String = "—",
        val deviceKsud: String = "—",
        val deviceKsu: String = "—",
        val deviceSelinux: String = "—",
        val deviceSeccomp: String = "—",
        val rootAvailable: Boolean = false,
        val backupStatus: String = "",
        val backupListJson: String = "",
        val profileCatalogJson: String = "",
        val updateStatus: String = "",
    )

    private var snapshot by mutableStateOf(Snapshot())
    private var currentTab by mutableIntStateOf(0)

    @JvmStatic
    fun openLogTab() { currentTab = 1 }

    @JvmStatic
    fun update(
        title: String,
        subtitle: String,
        log: String,
        samsung: Boolean,
        connected: Boolean,
        profileReady: Boolean,
        buildPending: Boolean,
        autoRoot: Boolean,
        galaxyBackend: Boolean,
        managerPackage: String,
        nextSummary: String,
        spoofedSummary: String,
        officialSummary: String,
        externalSusfs: Boolean,
        susfsEnabled: Boolean,
        susfsChecked: Boolean,
        susfsActive: Boolean,
        susfsChecking: Boolean,
        susfsActivating: Boolean,
        ksuActive: Boolean,
        runInProgress: Boolean,
        prepareInProgress: Boolean,
        runStage: String,
        runPhase: String,
        runReason: String,
        deviceMode: String,
        deviceModel: String,
        deviceKernel: String,
        deviceProfile: String,
        deviceKsud: String,
        deviceKsu: String,
        deviceSelinux: String,
        deviceSeccomp: String,
        rootAvailable: Boolean,
        backupStatus: String,
        backupListJson: String,
        profileCatalogJson: String,
        updateStatus: String,
    ) {
        snapshot = Snapshot(title, subtitle, log.takeLast(8_000), log.length > 8_000, samsung,
            connected, profileReady, buildPending, autoRoot, galaxyBackend,
            managerPackage, nextSummary, spoofedSummary, officialSummary,
            externalSusfs, susfsEnabled,
            susfsChecked, susfsActive, susfsChecking, susfsActivating, ksuActive,
            runInProgress, prepareInProgress,
            runStage, runPhase, runReason, deviceMode, deviceModel, deviceKernel,
            deviceProfile, deviceKsud, deviceKsu, deviceSelinux, deviceSeccomp,
            rootAvailable, backupStatus, backupListJson, profileCatalogJson, updateStatus)
    }

    @JvmStatic
    fun attach(view: ComposeView, actions: Actions) {
        view.setContent { GalaxyApp(actions) }
    }

    private fun translate(locale: Locale, japanese: String, english: String): String =
        when (locale.language) {
            Locale.JAPANESE.language -> japanese
            Locale.KOREAN.language -> korean[english] ?: english
            Locale.CHINESE.language -> {
                val traditional = locale.script == "Hant" || locale.country in listOf("TW", "HK", "MO")
                (if (traditional) traditionalChinese else simplifiedChinese)[english] ?: english
            }
            else -> english
        }

    @JvmStatic
    fun rootConfirmationTitle(context: Context): String = translate(
        context.resources.configuration.locales[0], "一時 root を実行しますか？", "Run temporary root?")

    @JvmStatic
    fun rootConfirmationMessage(context: Context, samsung: Boolean): String {
        val locale = context.resources.configuration.locales[0]
        val first = if (samsung) translate(locale,
            "Samsung の DEFEX / KDP 経路を1回実行します。選択中の KernelSU マネージャーが必要です。",
            "Run the Samsung DEFEX / KDP path once. The selected KernelSU manager is required.")
        else translate(locale, "一時 root を1回実行し、uid=0 のシェルを開きます。",
            "Run temporary root once and open a uid=0 shell.")
        return first + "\n\n" + translate(locale,
            "実行中は端末を操作しないでください。失敗した場合、再試行には端末の通常再起動が必要です。",
            "Do not use the device while it runs. If it fails, fully reboot the device before retrying.") +
            "\n\n" + translate(locale, "root は端末の通常再起動で解除されます。",
                "Root is cleared by a full device reboot.")
    }

    @JvmStatic
    fun rootRunLabel(context: Context): String = translate(
        context.resources.configuration.locales[0], "実行", "Run")

    @JvmStatic
    fun rootCancelLabel(context: Context): String = translate(
        context.resources.configuration.locales[0], "キャンセル", "Cancel")

    @JvmStatic
    fun rootRetryLabel(context: Context): String = translate(
        context.resources.configuration.locales[0], "再起動後に再試行", "Retry after reboot")

    @JvmStatic
    fun rootPausedLabel(context: Context): String = translate(
        context.resources.configuration.locales[0],
        "workqueue の競合でカーネルパニックが発生したため、このビルドの root 実行を停止しています。",
        "Root execution on this build is paused after a workqueue race caused a kernel panic.")

    @JvmStatic
    fun preparingLabel(context: Context): String = translate(
        context.resources.configuration.locales[0], "準備中…", "Preparing…")

    @JvmStatic
    fun preparedLabel(context: Context): String = translate(
        context.resources.configuration.locales[0], "準備完了", "Preparation complete")

    @JvmStatic
    fun prepareFailedLabel(context: Context): String = translate(
        context.resources.configuration.locales[0], "準備に失敗しました。ログを確認してください。",
        "Preparation failed. Check the log.")

    @JvmStatic
    fun rootRunningLabel(context: Context): String = translate(
        context.resources.configuration.locales[0], "root 処理中です", "Root is running")

    @JvmStatic
    fun shizukuPermissionLabel(context: Context): String = translate(
        context.resources.configuration.locales[0],
        "Shizuku の権限を許可してから、もう一度準備を押してください。",
        "Grant Shizuku access, then press Prepare again.")

    @JvmStatic
    fun shizukuConnectingLabel(context: Context): String = translate(
        context.resources.configuration.locales[0],
        "Shizuku に接続中…", "Connecting to Shizuku…")

    @JvmStatic
    fun shizukuToast(context: Context, english: String): String {
        val japanese = when (english) {
            "Shizuku access granted" -> "Shizuku の使用を許可しました"
            "Shizuku access denied" -> "Shizuku の使用が許可されませんでした"
            "Shizuku access is required for that" -> "この操作には Shizuku の権限が必要です"
            "Starting Shizuku..." -> "Shizuku を起動中…"
            "Grant Shizuku access, then press again" -> "Shizuku の権限を許可して、もう一度押してください"
            "Connecting to Shizuku..." -> "Shizuku に接続中…"
            "Shizuku is connected" -> "Shizuku に接続しました"
            "Install Shizuku first" -> "先に Shizuku をインストールしてください"
            "Shizuku started" -> "Shizuku を起動しました"
            "Finishing the Shizuku connection..." -> "Shizuku の接続を完了しています…"
            "Shizuku did not answer" -> "Shizuku から応答がありません。ログを確認してください"
            "Shizuku is not installed" -> "Shizuku がインストールされていません"
            "Grant Shizuku access, then press Download again" -> "Shizuku の権限を許可して、ダウンロードを再試行してください"
            "Connect Shizuku first - the profile list lives on the device" -> "プロファイル一覧を見るには Shizuku に接続してください"
            "Stored - connect Shizuku to stage it" -> "保存しました。反映するには Shizuku に接続してください"
            "Grant Shizuku access, then try again" -> "Shizuku の権限を許可して、再試行してください"
            "Could not bind Shizuku" -> "Shizuku に接続できませんでした。ログを確認してください"
            else -> english
        }
        return translate(context.resources.configuration.locales[0], japanese, english)
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun GalaxyApp(actions: Actions) {
        val context = LocalContext.current
        val dark = isSystemInDarkTheme()
        val colors = if (Build.VERSION.SDK_INT >= 31) {
            if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        } else {
            if (dark) darkColorScheme() else lightColorScheme()
        }
        val locale = context.resources.configuration.locales[0]
        fun tr(japanese: String, english: String) = translate(locale, japanese, english)
        var advancedPage by remember { mutableStateOf<String?>(null) }
        var advancedRevision by remember { mutableIntStateOf(0) }
        var showRootConfirmation by remember { mutableStateOf(false) }
        val state = snapshot
        var elapsedSeconds by remember { mutableLongStateOf(0L) }
        LaunchedEffect(state.runInProgress) {
            if (state.runInProgress) {
                val started = SystemClock.elapsedRealtime()
                while (true) {
                    elapsedSeconds = (SystemClock.elapsedRealtime() - started) / 1000L
                    delay(1_000)
                }
            } else {
                elapsedSeconds = 0L
            }
        }
        BackHandler(enabled = advancedPage != null) {
            advancedPage = when {
                advancedPage == "index" -> null
                advancedPage!!.startsWith("picker") -> "profile"
                else -> null
            }
        }

        MaterialTheme(colorScheme = colors) {
            val pageTitle = when {
                currentTab == 0 -> "Galaxy TimerRoot"
                currentTab == 1 -> tr("ログ", "Log")
                advancedPage != null -> AdvancedSettingsUi.pageTitle(context, advancedPage!!)
                else -> tr("設定", "Settings")
            }
            Scaffold(
                topBar = { CenterAlignedTopAppBar(title = { Text(pageTitle) }) },
                bottomBar = {
                    NavigationBar {
                        NavigationBarItem(
                            selected = currentTab == 0,
                            onClick = { currentTab = 0; advancedPage = null },
                            icon = { androidx.compose.material3.Icon(painterResource(R.drawable.ic_home), null) },
                            label = { Text(tr("ホーム", "Home")) },
                        )
                        NavigationBarItem(
                            selected = currentTab == 1,
                            onClick = { currentTab = 1; advancedPage = null },
                            icon = { androidx.compose.material3.Icon(painterResource(R.drawable.ic_log), null) },
                            label = { Text(tr("ログ", "Log")) },
                        )
                        NavigationBarItem(
                            selected = currentTab == 2,
                            onClick = { currentTab = 2; advancedPage = null },
                            icon = { androidx.compose.material3.Icon(painterResource(R.drawable.ic_settings), null) },
                            label = { Text(tr("設定", "Settings")) },
                        )
                    }
                },
            ) { inset ->
                AnimatedContent(targetState = currentTab to advancedPage,
                    transitionSpec = {
                        androidx.compose.animation.fadeIn(tween(180)) togetherWith
                            androidx.compose.animation.fadeOut(tween(120))
                    }, label = "page") { (shownTab, shownPage) ->
                    Column(
                        modifier = Modifier.fillMaxSize().padding(inset).verticalScroll(rememberScrollState())
                            .padding(horizontal = 18.dp, vertical = 12.dp)
                            .animateContentSize(),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                    when {
                        shownTab == 2 && shownPage != null -> {
                            @Suppress("UNUSED_VARIABLE") val refresh = advancedRevision
                            AdvancedSettingsUi.Screen(context, shownPage,
                                { advancedPage = if (it == "index") null else it },
                                { key, enabled ->
                                    actions.advancedAction(key, enabled)
                                    advancedRevision++
                                }, state.rootAvailable, state.deviceProfile,
                                state.backupStatus, state.backupListJson,
                                state.profileCatalogJson, state.updateStatus)
                        }
                        else -> when (shownTab) {
                        0 -> HomeScreen(state, actions, ::tr, elapsedSeconds) { showRootConfirmation = true }
                        1 -> LogScreen(state, actions, ::tr)
                        else -> SettingsScreen(state, actions, ::tr) { advancedPage = it }
                        }
                    }
                    }
                }
            }
            if (showRootConfirmation) {
                AlertDialog(
                    onDismissRequest = { showRootConfirmation = false },
                    title = { Text(tr("一時 root を実行しますか？", "Run temporary root?")) },
                    text = {
                        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Text(if (state.samsung)
                                tr("Samsung の DEFEX / KDP 経路を1回実行します。選択中の KernelSU マネージャーが必要です。",
                                    "Run the Samsung DEFEX / KDP path once. The selected KernelSU manager is required.")
                            else tr("一時 root を1回実行し、uid=0 のシェルを開きます。",
                                "Run temporary root once and open a uid=0 shell."))
                            Text(tr("実行中は端末を操作しないでください。失敗した場合、再試行には端末の通常再起動が必要です。",
                                "Do not use the device while it runs. If it fails, fully reboot the device before retrying."))
                            Text(tr("root は端末の通常再起動で解除されます。",
                                "Root is cleared by a full device reboot."))
                        }
                    },
                    confirmButton = {
                        TextButton(onClick = {
                            showRootConfirmation = false
                            actions.root()
                        }) { Text(tr("実行", "Run")) }
                    },
                    dismissButton = {
                        TextButton(onClick = { showRootConfirmation = false }) {
                            Text(tr("キャンセル", "Cancel"))
                        }
                    },
                )
            }
        }
    }

    @Composable
    private fun HomeScreen(s: Snapshot, actions: Actions, tr: (String, String) -> String,
                           elapsedSeconds: Long,
                           onRootRequest: () -> Unit) {
        val active = s.title == "Jailbreak mode" || s.title == "Root shell"
        val statusColor by animateColorAsState(
            targetValue = if (active) MaterialTheme.colorScheme.primaryContainer
                else MaterialTheme.colorScheme.surfaceContainerHigh,
            animationSpec = tween(220), label = "root status color")
        ElevatedCard(
            colors = CardDefaults.elevatedCardColors(
                containerColor = statusColor,
            ),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(Modifier.padding(22.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(tr("システム状態", "System status"), style = MaterialTheme.typography.labelLarge)
                Text(statusTitle(s.title, tr), style = MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.SemiBold)
                Text(statusSubtitle(s.subtitle, tr), style = MaterialTheme.typography.bodyMedium)
            }
        }
        if (!s.connected) {
            Button(onClick = actions::shizuku, modifier = Modifier.fillMaxWidth(),
                contentPadding = PaddingValues(vertical = 14.dp)) {
                Text(tr("Shizuku に接続", "Connect Shizuku"))
            }
        }
        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(tr("操作の流れ", "How it works"), style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold)
                FlowStep(1, "Shizuku", tr("起動・接続", "Start and connect"),
                    s.connected)
                HorizontalDivider()
                FlowStep(2, tr("端末を確認", "Check device"),
                    if (s.profileReady) tr("対応プロファイルあり", "Matching profile available")
                    else if (s.buildPending) tr("BZK6 は実行停止中", "BZK6 root is paused")
                    else tr("実行前に照合", "Checked before run"), s.profileReady)
                HorizontalDivider()
                FlowStep(3, tr("自動で準備", "Prepare automatically"),
                    tr("実行前にバイナリと設定を確認", "Binary and profile checked before run"),
                    s.runStage == "running" || s.runStage == "checking_result" || active)
                HorizontalDivider()
                FlowStep(4, tr("一時 root", "Temporary root"),
                    tr("結果を状態とログに表示", "Result shown in status and log"), active)
            }
        }
        if (s.buildPending) {
            ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(18.dp)) {
                    Text(tr("このビルドの root 実行は停止中", "Root is paused on this build"),
                        style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(6.dp))
                    Text(tr("前回の実行で workqueue の競合によるカーネルパニックが発生しました。修正が済むまで、この端末での root 実行を停止しています。",
                        "The previous run caused a workqueue race and kernel panic. Root execution on this device is paused until it is fixed."),
                        style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
        if (s.runInProgress) {
            ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(tr("実行中", "Running"), style = MaterialTheme.typography.titleMedium)
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    Text(when (s.runStage) {
                        "media_cache" -> tr("モジュール読込み前にメディアのSELinuxキャッシュを更新中。初回は約1分かかることがあります。",
                            "Updating the media SELinux cache before modules load. The first run may take about a minute.")
                        "running" -> tr("カーネル処理を実行中。完了まで数分かかることがあります。",
                            "Running the kernel stage. This may take several minutes.")
                        "checking_result" -> tr("結果を確認中", "Checking the result")
                        else -> tr("バイナリと端末を確認中", "Checking the binary and device")
                    })
                    Text(AdvancedSettingsUi.localize(LocalContext.current,
                        "Elapsed: ${elapsedSeconds}s", "経過: ${elapsedSeconds}秒",
                        "경과: ${elapsedSeconds}초", "已用时间：${elapsedSeconds}秒",
                        "經過時間：${elapsedSeconds}秒"),
                        style = MaterialTheme.typography.bodySmall)
                }
            }
        } else if (s.prepareInProgress) {
            ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(tr("準備中…", "Preparing…"), style = MaterialTheme.typography.titleMedium)
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    Text(tr("バイナリと設定を配置・確認しています。",
                        "Installing and checking the binary and profile."))
                }
            }
        } else if (!active && (s.runPhase == "FAILED" || s.runPhase == "RUNNING")) {
            ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(tr("この起動では再実行できません", "Cannot retry in this boot"),
                        style = MaterialTheme.typography.titleMedium)
                    Text(if (s.runReason == "timer_site_wrong")
                        tr("実行時のカーネルアドレスがプロファイルと一致しませんでした。修正後、端末を通常再起動して試してください。",
                            "The runtime kernel address did not match the profile. After a fix, fully reboot the device before retrying.")
                    else tr("前回の実行が失敗または中断しました。再試行には端末の通常再起動が必要です。",
                        "The previous run failed or was interrupted. Fully reboot the device before retrying."))
                }
            }
        }
        Button(
            onClick = onRootRequest,
            enabled = s.connected && !s.buildPending && !active &&
                !s.runInProgress && !s.prepareInProgress && s.runPhase == "READY",
            modifier = Modifier.fillMaxWidth(),
            contentPadding = PaddingValues(vertical = 14.dp),
        ) { Text(if (s.runInProgress) tr("実行中…", "Running…")
            else if (active) tr("root 動作中", "Root is active")
            else if (s.runPhase != "READY") tr("再起動後に再試行", "Retry after reboot")
            else tr("一時 root を開始", "Start temporary root")) }
        if (s.connected) Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            FilledTonalButton(onClick = actions::shizuku, modifier = Modifier.weight(1f)) {
                Text("Shizuku")
            }
            FilledTonalButton(onClick = actions::prepare,
                enabled = !s.prepareInProgress && !s.runInProgress,
                modifier = Modifier.weight(1f)) {
                Text(if (s.prepareInProgress) tr("準備中…", "Preparing…")
                    else tr("準備", "Prepare"))
            }
        }
        if (active) {
            TextButton(onClick = actions::stop) { Text(tr("root シェルを閉じる", "Close root shell")) }
        }
        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(tr("実行モード", "Execution mode"), style = MaterialTheme.typography.titleMedium)
                Text(if (s.samsung) "Samsung · DEFEX / KDP" else tr("汎用", "Generic"))
                Text(tr("自動起動: ", "Auto-root: ") +
                    if (s.autoRoot) tr("有効", "On") else tr("無効", "Off"))
            }
        }
        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
                Text(tr("端末情報", "Device"), style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold)
                listOf(
                    tr("モード", "Mode") to s.deviceMode,
                    tr("機種", "Model") to s.deviceModel,
                    tr("カーネル", "Kernel") to s.deviceKernel,
                    tr("プロファイル", "Profile") to s.deviceProfile
                        .replace(" (auto)", " (" + tr("自動", "auto") + ")")
                        .replace(" (pinned)", " (" + tr("固定", "pinned") + ")"),
                    "ksud" to s.deviceKsud,
                    "KernelSU" to s.deviceKsu,
                    "SELinux" to s.deviceSelinux,
                    "Seccomp" to s.deviceSeccomp,
                ).forEachIndexed { index, (name, value) ->
                    if (index > 0) HorizontalDivider()
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(name, style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(1f))
                        Text(value, style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(2f))
                    }
                }
            }
        }
    }

    @Composable
    private fun LogScreen(s: Snapshot, actions: Actions, tr: (String, String) -> String) {
        val clipboard = LocalContext.current.getSystemService(ClipboardManager::class.java)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilledTonalButton(onClick = {
                clipboard?.setPrimaryClip(ClipData.newPlainText("Galaxy TimerRoot log", s.log))
            },
                enabled = s.log.isNotBlank()) { Text(tr("表示中のログをコピー", "Copy shown log")) }
            FilledTonalButton(onClick = { actions.advancedAction("export-logs", false) }) {
                Text(tr("ZIP を書き出す", "Export ZIP"))
            }
        }
        if (s.logTruncated) Text(tr("古いログは画面上で省略しています。ZIP には完全なログを保存できます。",
            "Older lines are omitted here. Export a ZIP for the full log."),
            style = MaterialTheme.typography.bodySmall)
        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Text(
                s.log.ifEmpty { tr("まだログはありません。", "No log yet.") },
                modifier = Modifier.padding(18.dp),
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                lineHeight = 18.sp,
            )
        }
    }

    @Composable
    private fun SettingsScreen(s: Snapshot, actions: Actions, tr: (String, String) -> String,
                               onAdvanced: (String) -> Unit) {
        if (s.galaxyBackend) {
            Text(tr("root マネージャー", "Root manager"),
                style = MaterialTheme.typography.titleLarge)
            ManagerChoice("KernelSU-Next · 3.5.0+", localizeManagerSummary(s.nextSummary, tr),
                s.managerPackage == GalaxyBackendPolicy.NEXT) {
                actions.manager(GalaxyBackendPolicy.NEXT)
            }
            if (s.spoofedSummary != "Not installed") ManagerChoice(
                "KernelSU-Next · 3.5.0+ (spoofed)",
                localizeManagerSummary(s.spoofedSummary, tr),
                s.managerPackage == GalaxyBackendPolicy.NEXT_SPOOFED) {
                actions.manager(GalaxyBackendPolicy.NEXT_SPOOFED)
            }
            ManagerChoice("KernelSU", localizeManagerSummary(s.officialSummary, tr),
                s.managerPackage == GalaxyBackendPolicy.OFFICIAL) {
                actions.manager(GalaxyBackendPolicy.OFFICIAL)
            }
            Text(tr("別のマネージャーへ切り替えるには端末の再起動が必要です。",
                "A full device reboot is required before switching managers."),
                style = MaterialTheme.typography.bodySmall)
            if (s.externalSusfs) ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("SuSFS 2.4.0", style = MaterialTheme.typography.titleMedium)
                    Text(AdvancedSettingsUi.localize(LocalContext.current,
                        "For KernelSU-Next 3.5.0 or newer, install the separate SuSFS module in the manager and fully reboot the device.",
                        "KernelSU-Next 3.5.0以降では別配布のSuSFSモジュールをマネージャーで入れ、端末を通常再起動して反映します。",
                        "KernelSU-Next 3.5.0 이상은 별도 SuSFS 모듈을 관리자에서 설치하고 기기를 완전히 재부팅해 적용하세요.",
                        "KernelSU-Next 3.5.0 及更高版本请在管理器中安装独立的 SuSFS 模块，并完整重启设备以生效。",
                        "KernelSU-Next 3.5.0 及更高版本請在管理器中安裝獨立的 SuSFS 模組，並完整重新啟動裝置以生效。"),
                        style = MaterialTheme.typography.bodySmall)
                    FilledTonalButton(onClick = actions::openSusfs) {
                        Text(AdvancedSettingsUi.localize(LocalContext.current,
                            "Open SuSFS release", "SuSFS配布ページを開く",
                            "SuSFS 배포 페이지 열기", "打开 SuSFS 发布页", "開啟 SuSFS 發布頁"))
                    }
                }
            } else ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("SUSFS", style = MaterialTheme.typography.titleMedium)
                            Text(tr("root 成功後に自動有効化", "Automatically enable after root"),
                                style = MaterialTheme.typography.bodySmall)
                        }
                        Switch(checked = s.susfsEnabled, onCheckedChange = actions::susfs)
                    }
                    Text(if (s.susfsActive) tr("この起動中は有効", "Active for this boot")
                        else if (s.susfsActivating) tr("有効化中…", "Enabling…")
                        else if (s.susfsChecking) tr("状態を確認中…", "Checking status…")
                        else if (s.susfsChecked) tr("未有効", "Inactive")
                        else tr("状態を確認してください", "Check the current status"),
                        style = MaterialTheme.typography.bodyMedium)
                    if (s.susfsActivating) LinearProgressIndicator(Modifier.fillMaxWidth())
                    if (!s.susfsActive && !s.ksuActive) {
                        Text(tr("先に一時 root を実行してください。", "Run temporary root first."),
                            style = MaterialTheme.typography.bodySmall)
                    } else if (!s.susfsActive && !s.connected) {
                        Text(tr("root 操作には Shizuku の接続が必要です。",
                            "Connect Shizuku to use root actions."),
                            style = MaterialTheme.typography.bodySmall)
                    } else if (!s.susfsActive && !s.susfsChecked && !s.susfsChecking) {
                        Text(tr("SUSFS の状態を確認できません。TimerRoot の Superuser 許可を確認してください。",
                            "Cannot check SUSFS status. Check TimerRoot's Superuser permission."),
                            style = MaterialTheme.typography.bodySmall)
                        TextButton(onClick = actions::openManager) {
                            Text(tr("KernelSU マネージャーを開く", "Open KernelSU manager"))
                        }
                    } else if (!s.susfsActive && !s.susfsEnabled) {
                        Text(tr("自動有効化はオフです。手動で有効化できます。",
                            "Automatic activation is off; manual activation is available."),
                            style = MaterialTheme.typography.bodySmall)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextButton(onClick = actions::checkSusfs,
                            enabled = s.connected && !s.susfsChecking && !s.susfsActivating) {
                            Text(tr("状態確認", "Check status"))
                        }
                        FilledTonalButton(onClick = actions::activateSusfs,
                            enabled = s.susfsChecked && !s.susfsActive &&
                                !s.susfsChecking && !s.susfsActivating &&
                                s.ksuActive && s.connected &&
                                !s.runInProgress) {
                            Text(tr("今すぐ有効化", "Activate now"))
                        }
                    }
                }
            }
        }
        if (!s.galaxyBackend) {
            ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(18.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Samsung mode", style = MaterialTheme.typography.titleMedium)
                        Text("DEFEX / KDP", style = MaterialTheme.typography.bodySmall)
                    }
                    Spacer(Modifier.width(12.dp))
                    Switch(checked = s.samsung, onCheckedChange = actions::samsung)
                }
            }
        }
        Text(tr("詳細設定", "More settings"), style = MaterialTheme.typography.titleMedium)
        AdvancedSettingsUi.Index(LocalContext.current, onAdvanced)
        TextButton(onClick = actions::reboot) { Text(tr("端末を再起動", "Reboot device")) }
    }

    @Composable
    private fun ManagerChoice(title: String, summary: String, selected: Boolean,
                              onClick: () -> Unit) {
        ElevatedCard(modifier = Modifier.fillMaxWidth(), onClick = onClick) {
            Row(Modifier.fillMaxWidth().padding(16.dp),
                verticalAlignment = Alignment.CenterVertically) {
                RadioButton(selected = selected, onClick = onClick)
                Spacer(Modifier.width(12.dp))
                Column {
                    Text(title, style = MaterialTheme.typography.titleMedium)
                    Text(summary, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }

    private fun statusTitle(raw: String, tr: (String, String) -> String) = when (raw) {
        "Jailbreak mode" -> tr("KernelSU 動作中", raw)
        "Root shell" -> tr("root シェル動作中", raw)
        "Ready" -> tr("準備完了", raw)
        "Not connected" -> tr("未接続", raw)
        else -> raw
    }

    private fun localizeManagerSummary(summary: String, tr: (String, String) -> String) =
        when {
            summary == "Not installed" -> tr("未インストール", "Not installed")
            summary.endsWith(" · compatible") ->
                summary.removeSuffix("compatible") + tr("対応", "compatible")
            summary.endsWith(" · unsupported version") ->
                summary.removeSuffix("unsupported version") + tr("非対応のバージョン", "unsupported version")
            else -> summary
        }

    private fun statusSubtitle(raw: String, tr: (String, String) -> String) = when (raw) {
        "Start Shizuku first" -> tr("Shizuku を起動してください", raw)
        "Shizuku connected · no root yet" -> tr("Shizuku 接続済み · root は未起動", raw)
        "Shizuku is running · connecting..." -> tr("Shizuku に接続中…", raw)
        "Shizuku is running · grant permission" -> tr("Shizuku の権限を許可してください", raw)
        "KernelSU loaded · su in u:r:ksu:s0 · gone after reboot" ->
            tr("KernelSU 動作中 · 再起動で解除", raw)
        "KernelSU loaded · checking SUSFS access" ->
            tr("KernelSU 動作中 · SUSFS の権限を確認中", raw)
        "uid=0 · u:r:shell:s0 · gone after reboot" -> tr("uid=0 · 再起動で解除", raw)
        else -> raw
    }

    @Composable
    private fun FlowStep(number: Int, title: String, detail: String, complete: Boolean) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            Surface(
                shape = CircleShape,
                color = if (complete) MaterialTheme.colorScheme.primary
                else MaterialTheme.colorScheme.secondaryContainer,
            ) {
                Text(
                    number.toString(),
                    modifier = Modifier.padding(horizontal = 13.dp, vertical = 8.dp),
                    color = if (complete) MaterialTheme.colorScheme.onPrimary
                    else MaterialTheme.colorScheme.onSecondaryContainer,
                    style = MaterialTheme.typography.labelLarge,
                )
            }
            Column {
                Text(title, style = MaterialTheme.typography.titleSmall)
                Text(detail, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }

    private val korean = mapOf(
        "auto" to "자동", "pinned" to "고정",
        "Device" to "기기 정보", "Mode" to "모드", "Model" to "기종",
        "Kernel" to "커널", "Profile" to "프로필",
        "KernelSU loaded · checking SUSFS access" to
            "KernelSU 실행 중 · SUSFS 권한 확인 중",
        "Home" to "홈", "Log" to "로그", "Settings" to "설정",
        "System status" to "시스템 상태", "How it works" to "진행 순서",
        "Start and connect" to "시작 및 연결", "Check device" to "기기 확인",
        "Matching profile available" to "호환 프로필 확인됨",
        "BZK6 is under verification" to "BZK6 검증 중",
        "Checked before run" to "실행 전 확인",
        "Prepare automatically" to "자동 준비", "Binary and profile checked before run" to "실행 전 바이너리와 프로필 확인",
        "Temporary root" to "임시 루트", "Result shown in status and log" to "결과는 상태와 로그에 표시",
        "This build is under verification" to "이 빌드는 검증 중입니다",
        "BZK6 root is paused" to "BZK6 루트 실행 중지", "Root is paused on this build" to "이 빌드에서 루트 실행이 중지되었습니다",
        "The previous run caused a workqueue race and kernel panic. Root execution on this device is paused until it is fixed." to
            "이전 실행에서 workqueue 경합으로 커널 패닉이 발생했습니다. 수정될 때까지 이 기기에서 루트 실행을 중지합니다.",
        "Start temporary root" to "임시 루트 시작", "Prepare" to "준비",
        "Connect Shizuku" to "Shizuku 연결", "More settings" to "추가 설정",
        "Copy shown log" to "표시된 로그 복사", "Export ZIP" to "ZIP 내보내기",
        "Older lines are omitted here. Export a ZIP for the full log." to
            "이전 로그는 화면에서 생략됩니다. 전체 로그를 ZIP으로 내보내세요.",
        "Preparing…" to "준비 중…", "Preparation complete" to "준비 완료",
        "Preparation failed. Check the log." to "준비에 실패했습니다. 로그를 확인하세요.",
        "Root is running" to "루트 실행 중",
        "Updating the media SELinux cache before modules load. The first run may take about a minute." to
            "모듈을 불러오기 전에 미디어 SELinux 캐시를 갱신합니다. 처음에는 약 1분 걸릴 수 있습니다.",
        "Installing and checking the binary and profile." to "바이너리와 프로필을 설치하고 확인 중입니다.",
        "Grant Shizuku access, then press Prepare again." to "Shizuku 권한을 허용한 뒤 준비를 다시 누르세요.",
        "Connecting to Shizuku…" to "Shizuku 연결 중…",
        "Root is active" to "루트 실행 중",
        "Close root shell" to "루트 셸 닫기", "Execution mode" to "실행 모드",
        "Generic" to "일반", "Auto-root: " to "자동 루트: ", "On" to "켜짐", "Off" to "꺼짐",
        "Run log" to "실행 로그", "No log yet." to "아직 로그가 없습니다.",
        "Open advanced controls" to "고급 설정 열기",
        "Open profiles, module recovery, and auto-root controls here." to "프로필, 모듈 복구, 자동 루트 설정을 엽니다.",
        "Reboot device" to "기기 재시작",
        "Root manager" to "루트 관리자", "Not installed" to "설치되지 않음",
        "compatible" to "호환", "unsupported version" to "지원되지 않는 버전",
        "Activate after root succeeds" to "루트 성공 후 활성화",
        "Automatically enable after root" to "루트 성공 후 자동 활성화",
        "Enabling…" to "활성화 중…", "Checking status…" to "상태 확인 중…",
        "Run temporary root first." to "먼저 임시 루트를 실행하세요.",
        "Connect Shizuku to use root actions." to "루트 작업을 사용하려면 Shizuku를 연결하세요.",
        "Cannot check SUSFS status. Check TimerRoot's Superuser permission." to
            "SUSFS 상태를 확인할 수 없습니다. TimerRoot의 Superuser 권한을 확인하세요.",
        "Open KernelSU manager" to "KernelSU 관리자 열기",
        "Automatic activation is off; manual activation is available." to
            "자동 활성화가 꺼져 있습니다. 수동으로 활성화할 수 있습니다.",
        "Activate now" to "지금 활성화",
        "Active for this boot" to "이번 부팅에서 활성화됨", "Inactive" to "비활성",
        "Check the current status" to "현재 상태를 확인하세요", "Check status" to "상태 확인",
        "Activate" to "활성화", "A full device reboot is required before switching managers." to
            "관리자를 변경하려면 기기를 완전히 재시작해야 합니다.",
        "Jailbreak mode" to "KernelSU 실행 중", "Root shell" to "루트 셸 실행 중",
        "Ready" to "준비 완료", "Not connected" to "연결되지 않음",
        "Start Shizuku first" to "Shizuku를 시작하세요",
        "Shizuku connected · no root yet" to "Shizuku 연결됨 · 루트 미실행",
        "Shizuku is running · connecting..." to "Shizuku 연결 중…",
        "Shizuku is running · grant permission" to "Shizuku 권한을 허용하세요",
        "KernelSU loaded · su in u:r:ksu:s0 · gone after reboot" to "KernelSU 실행 중 · 재시작 후 해제",
        "uid=0 · u:r:shell:s0 · gone after reboot" to "uid=0 · 재시작 후 해제",
        "Run temporary root?" to "임시 루트를 실행할까요?",
        "Run the Samsung DEFEX / KDP path once. The selected KernelSU manager is required." to
            "Samsung DEFEX / KDP 경로를 한 번 실행합니다. 선택한 KernelSU 관리자가 필요합니다.",
        "Run temporary root once and open a uid=0 shell." to "임시 루트를 한 번 실행하고 uid=0 셸을 엽니다.",
        "Do not use the device while it runs. If it fails, fully reboot the device before retrying." to
            "실행 중에는 기기를 사용하지 마세요. 실패하면 재시도 전에 기기를 완전히 재시작하세요.",
        "Root is cleared by a full device reboot." to "기기를 완전히 재시작하면 루트가 해제됩니다.",
        "Run" to "실행", "Cancel" to "취소", "Running" to "실행 중",
        "Running the kernel stage. This may take several minutes." to "커널 단계를 실행 중입니다. 몇 분 걸릴 수 있습니다.",
        "Checking the result" to "결과 확인 중", "Checking the binary and device" to "바이너리와 기기 확인 중",
        "Cannot retry in this boot" to "이번 부팅에서는 재시도할 수 없습니다",
        "The runtime kernel address did not match the profile. After a fix, fully reboot the device before retrying." to
            "실행 중 커널 주소가 프로필과 일치하지 않았습니다. 수정 후 기기를 완전히 재시작하고 재시도하세요.",
        "The previous run failed or was interrupted. Fully reboot the device before retrying." to
            "이전 실행이 실패하거나 중단되었습니다. 재시도하려면 기기를 완전히 재시작하세요.",
        "Running…" to "실행 중…", "Retry after reboot" to "재시작 후 재시도",
        "Root execution on this build is paused after a workqueue race caused a kernel panic." to "workqueue 경합으로 커널 패닉이 발생하여 이 빌드의 루트 실행을 중지했습니다.",
        "Shizuku access granted" to "Shizuku 권한을 허용했습니다", "Shizuku access denied" to "Shizuku 권한이 거부되었습니다",
        "Shizuku access is required for that" to "이 작업에는 Shizuku 권한이 필요합니다",
        "Starting Shizuku..." to "Shizuku 시작 중…", "Grant Shizuku access, then press again" to "Shizuku 권한을 허용한 뒤 다시 누르세요",
        "Connecting to Shizuku..." to "Shizuku 연결 중…", "Shizuku is connected" to "Shizuku가 연결되었습니다",
        "Install Shizuku first" to "먼저 Shizuku를 설치하세요", "Shizuku started" to "Shizuku가 시작되었습니다",
        "Finishing the Shizuku connection..." to "Shizuku 연결을 마치는 중…", "Shizuku did not answer" to "Shizuku가 응답하지 않습니다. 로그를 확인하세요",
        "Shizuku is not installed" to "Shizuku가 설치되지 않았습니다",
        "Grant Shizuku access, then press Download again" to "Shizuku 권한을 허용하고 다운로드를 다시 시도하세요",
        "Connect Shizuku first - the profile list lives on the device" to "프로필 목록을 보려면 Shizuku에 연결하세요",
        "Stored - connect Shizuku to stage it" to "저장했습니다. 적용하려면 Shizuku에 연결하세요",
        "Grant Shizuku access, then try again" to "Shizuku 권한을 허용하고 다시 시도하세요",
        "Could not bind Shizuku" to "Shizuku에 연결할 수 없습니다. 로그를 확인하세요",
    )

    private val simplifiedChinese = mapOf(
        "auto" to "自动", "pinned" to "固定",
        "Device" to "设备信息", "Mode" to "模式", "Model" to "型号",
        "Kernel" to "内核", "Profile" to "配置",
        "KernelSU loaded · checking SUSFS access" to
            "KernelSU 已运行 · 正在检查 SUSFS 权限",
        "Home" to "主页", "Log" to "日志", "Settings" to "设置",
        "System status" to "系统状态", "How it works" to "操作流程",
        "Start and connect" to "启动并连接", "Check device" to "检查设备",
        "Matching profile available" to "已找到匹配配置",
        "BZK6 is under verification" to "BZK6 正在验证",
        "Checked before run" to "运行前检查",
        "Prepare automatically" to "自动准备", "Binary and profile checked before run" to "运行前检查程序和配置",
        "Temporary root" to "临时 Root", "Result shown in status and log" to "结果显示在状态和日志中",
        "This build is under verification" to "此版本正在验证",
        "BZK6 root is paused" to "BZK6 Root 已暂停", "Root is paused on this build" to "此版本的 Root 已暂停",
        "The previous run caused a workqueue race and kernel panic. Root execution on this device is paused until it is fixed." to
            "上次运行因 workqueue 竞争触发内核崩溃。修复前暂停此设备的 Root 运行。",
        "Start temporary root" to "启动临时 Root", "Prepare" to "准备",
        "Connect Shizuku" to "连接 Shizuku", "More settings" to "更多设置",
        "Copy shown log" to "复制显示的日志", "Export ZIP" to "导出 ZIP",
        "Older lines are omitted here. Export a ZIP for the full log." to
            "较早的日志未在此显示。导出 ZIP 可保存完整日志。",
        "Preparing…" to "准备中…", "Preparation complete" to "准备完成",
        "Preparation failed. Check the log." to "准备失败，请查看日志。",
        "Root is running" to "Root 正在运行",
        "Updating the media SELinux cache before modules load. The first run may take about a minute." to
            "正在加载模块前更新媒体 SELinux 缓存。首次可能需要约一分钟。",
        "Installing and checking the binary and profile." to "正在安装并检查程序和配置。",
        "Grant Shizuku access, then press Prepare again." to "授予 Shizuku 权限后再次点击准备。",
        "Connecting to Shizuku…" to "正在连接 Shizuku…",
        "Root is active" to "Root 运行中",
        "Close root shell" to "关闭 Root Shell", "Execution mode" to "运行模式",
        "Generic" to "通用", "Auto-root: " to "自动 Root：", "On" to "开启", "Off" to "关闭",
        "Run log" to "运行日志", "No log yet." to "暂无日志。",
        "Open advanced controls" to "打开高级设置",
        "Open profiles, module recovery, and auto-root controls here." to "在此打开配置、模块恢复及自动 Root 设置。",
        "Reboot device" to "重启设备",
        "Root manager" to "Root 管理器", "Not installed" to "未安装",
        "compatible" to "兼容", "unsupported version" to "不支持的版本",
        "Activate after root succeeds" to "Root 成功后启用",
        "Automatically enable after root" to "获得 Root 后自动启用",
        "Enabling…" to "正在启用…", "Checking status…" to "正在检查状态…",
        "Run temporary root first." to "请先运行临时 Root。",
        "Connect Shizuku to use root actions." to "请连接 Shizuku 以使用 Root 功能。",
        "Cannot check SUSFS status. Check TimerRoot's Superuser permission." to
            "无法检查 SUSFS 状态。请确认 TimerRoot 的 Superuser 权限。",
        "Open KernelSU manager" to "打开 KernelSU 管理器",
        "Automatic activation is off; manual activation is available." to
            "自动启用已关闭，仍可手动启用。",
        "Activate now" to "立即启用",
        "Active for this boot" to "本次启动中已启用", "Inactive" to "未启用",
        "Check the current status" to "请检查当前状态", "Check status" to "检查状态",
        "Activate" to "启用", "A full device reboot is required before switching managers." to
            "切换管理器前需要完整重启设备。",
        "Jailbreak mode" to "KernelSU 运行中", "Root shell" to "Root Shell 运行中",
        "Ready" to "准备就绪", "Not connected" to "未连接",
        "Start Shizuku first" to "请先启动 Shizuku",
        "Shizuku connected · no root yet" to "Shizuku 已连接 · 尚未 Root",
        "Shizuku is running · connecting..." to "正在连接 Shizuku…",
        "Shizuku is running · grant permission" to "请授予 Shizuku 权限",
        "KernelSU loaded · su in u:r:ksu:s0 · gone after reboot" to "KernelSU 运行中 · 重启后失效",
        "uid=0 · u:r:shell:s0 · gone after reboot" to "uid=0 · 重启后失效",
        "Run temporary root?" to "运行临时 Root？",
        "Run the Samsung DEFEX / KDP path once. The selected KernelSU manager is required." to
            "运行一次 Samsung DEFEX / KDP 路径。需要所选的 KernelSU 管理器。",
        "Run temporary root once and open a uid=0 shell." to "运行一次临时 Root 并打开 uid=0 Shell。",
        "Do not use the device while it runs. If it fails, fully reboot the device before retrying." to
            "运行期间请勿操作设备。如果失败，重试前需要完整重启设备。",
        "Root is cleared by a full device reboot." to "完整重启设备后 Root 将失效。",
        "Run" to "运行", "Cancel" to "取消", "Running" to "运行中",
        "Running the kernel stage. This may take several minutes." to "正在运行内核阶段，可能需要几分钟。",
        "Checking the result" to "正在检查结果", "Checking the binary and device" to "正在检查程序和设备",
        "Cannot retry in this boot" to "本次启动中无法重试",
        "The runtime kernel address did not match the profile. After a fix, fully reboot the device before retrying." to
            "运行时内核地址与配置不匹配。修复后请完整重启设备再试。",
        "The previous run failed or was interrupted. Fully reboot the device before retrying." to
            "上次运行失败或中断。请完整重启设备后重试。",
        "Running…" to "运行中…", "Retry after reboot" to "重启后重试",
        "Root execution on this build is paused after a workqueue race caused a kernel panic." to "由于 workqueue 竞争触发内核崩溃，已暂停此版本的 Root 运行。",
        "Shizuku access granted" to "已授予 Shizuku 权限", "Shizuku access denied" to "Shizuku 权限被拒绝",
        "Shizuku access is required for that" to "此操作需要 Shizuku 权限",
        "Starting Shizuku..." to "正在启动 Shizuku…", "Grant Shizuku access, then press again" to "授予 Shizuku 权限后再按一次",
        "Connecting to Shizuku..." to "正在连接 Shizuku…", "Shizuku is connected" to "Shizuku 已连接",
        "Install Shizuku first" to "请先安装 Shizuku", "Shizuku started" to "Shizuku 已启动",
        "Finishing the Shizuku connection..." to "正在完成 Shizuku 连接…", "Shizuku did not answer" to "Shizuku 没有响应，请查看日志",
        "Shizuku is not installed" to "未安装 Shizuku",
        "Grant Shizuku access, then press Download again" to "授予 Shizuku 权限后重新下载",
        "Connect Shizuku first - the profile list lives on the device" to "查看配置列表需要先连接 Shizuku",
        "Stored - connect Shizuku to stage it" to "已保存。连接 Shizuku 后可应用",
        "Grant Shizuku access, then try again" to "授予 Shizuku 权限后重试",
        "Could not bind Shizuku" to "无法连接 Shizuku，请查看日志",
    )

    private val traditionalChinese = mapOf(
        "auto" to "自動", "pinned" to "固定",
        "Device" to "裝置資訊", "Mode" to "模式", "Model" to "型號",
        "Kernel" to "核心", "Profile" to "設定檔",
        "KernelSU loaded · checking SUSFS access" to
            "KernelSU 已運作 · 正在檢查 SUSFS 權限",
        "Home" to "首頁", "Log" to "記錄", "Settings" to "設定",
        "System status" to "系統狀態", "How it works" to "操作流程",
        "Start and connect" to "啟動並連線", "Check device" to "檢查裝置",
        "Matching profile available" to "已找到相符設定",
        "BZK6 is under verification" to "BZK6 驗證中",
        "Checked before run" to "執行前檢查",
        "Prepare automatically" to "自動準備", "Binary and profile checked before run" to "執行前檢查程式與設定",
        "Temporary root" to "暫時 Root", "Result shown in status and log" to "結果顯示於狀態與記錄",
        "This build is under verification" to "此版本正在驗證",
        "BZK6 root is paused" to "BZK6 Root 已暫停", "Root is paused on this build" to "此版本的 Root 已暫停",
        "The previous run caused a workqueue race and kernel panic. Root execution on this device is paused until it is fixed." to
            "上次執行因 workqueue 競爭觸發核心當機。修正前暫停此裝置的 Root 執行。",
        "Start temporary root" to "啟動暫時 Root", "Prepare" to "準備",
        "Connect Shizuku" to "連線 Shizuku", "More settings" to "更多設定",
        "Copy shown log" to "複製顯示的記錄", "Export ZIP" to "匯出 ZIP",
        "Older lines are omitted here. Export a ZIP for the full log." to
            "較早的記錄未在此顯示。匯出 ZIP 可儲存完整記錄。",
        "Preparing…" to "準備中…", "Preparation complete" to "準備完成",
        "Preparation failed. Check the log." to "準備失敗，請查看記錄。",
        "Root is running" to "Root 正在執行",
        "Updating the media SELinux cache before modules load. The first run may take about a minute." to
            "正在載入模組前更新媒體 SELinux 快取。首次可能需要約一分鐘。",
        "Installing and checking the binary and profile." to "正在安裝並檢查程式與設定。",
        "Grant Shizuku access, then press Prepare again." to "授予 Shizuku 權限後再次點選準備。",
        "Connecting to Shizuku…" to "正在連線 Shizuku…",
        "Root is active" to "Root 執行中",
        "Close root shell" to "關閉 Root Shell", "Execution mode" to "執行模式",
        "Generic" to "通用", "Auto-root: " to "自動 Root：", "On" to "開啟", "Off" to "關閉",
        "Run log" to "執行記錄", "No log yet." to "尚無記錄。",
        "Open advanced controls" to "開啟進階設定",
        "Open profiles, module recovery, and auto-root controls here." to "在此開啟設定、模組復原與自動 Root 控制。",
        "Reboot device" to "重新啟動裝置",
        "Root manager" to "Root 管理器", "Not installed" to "未安裝",
        "compatible" to "相容", "unsupported version" to "不支援的版本",
        "Activate after root succeeds" to "Root 成功後啟用",
        "Automatically enable after root" to "取得 Root 後自動啟用",
        "Enabling…" to "正在啟用…", "Checking status…" to "正在檢查狀態…",
        "Run temporary root first." to "請先執行暫時 Root。",
        "Connect Shizuku to use root actions." to "請連接 Shizuku 以使用 Root 功能。",
        "Cannot check SUSFS status. Check TimerRoot's Superuser permission." to
            "無法檢查 SUSFS 狀態。請確認 TimerRoot 的 Superuser 權限。",
        "Open KernelSU manager" to "開啟 KernelSU 管理器",
        "Automatic activation is off; manual activation is available." to
            "自動啟用已關閉，仍可手動啟用。",
        "Activate now" to "立即啟用",
        "Active for this boot" to "本次啟動中已啟用", "Inactive" to "未啟用",
        "Check the current status" to "請檢查目前狀態", "Check status" to "檢查狀態",
        "Activate" to "啟用", "A full device reboot is required before switching managers." to
            "切換管理器前需要完整重新啟動裝置。",
        "Jailbreak mode" to "KernelSU 執行中", "Root shell" to "Root Shell 執行中",
        "Ready" to "準備完成", "Not connected" to "未連線",
        "Start Shizuku first" to "請先啟動 Shizuku",
        "Shizuku connected · no root yet" to "Shizuku 已連線 · 尚未 Root",
        "Shizuku is running · connecting..." to "正在連線 Shizuku…",
        "Shizuku is running · grant permission" to "請授予 Shizuku 權限",
        "KernelSU loaded · su in u:r:ksu:s0 · gone after reboot" to "KernelSU 執行中 · 重新啟動後失效",
        "uid=0 · u:r:shell:s0 · gone after reboot" to "uid=0 · 重新啟動後失效",
        "Run temporary root?" to "執行暫時 Root？",
        "Run the Samsung DEFEX / KDP path once. The selected KernelSU manager is required." to
            "執行一次 Samsung DEFEX / KDP 路徑。需要所選的 KernelSU 管理器。",
        "Run temporary root once and open a uid=0 shell." to "執行一次暫時 Root 並開啟 uid=0 Shell。",
        "Do not use the device while it runs. If it fails, fully reboot the device before retrying." to
            "執行期間請勿操作裝置。若失敗，重試前需完整重新啟動裝置。",
        "Root is cleared by a full device reboot." to "完整重新啟動裝置後 Root 將失效。",
        "Run" to "執行", "Cancel" to "取消", "Running" to "執行中",
        "Running the kernel stage. This may take several minutes." to "正在執行核心階段，可能需要幾分鐘。",
        "Checking the result" to "正在檢查結果", "Checking the binary and device" to "正在檢查程式與裝置",
        "Cannot retry in this boot" to "本次啟動中無法重試",
        "The runtime kernel address did not match the profile. After a fix, fully reboot the device before retrying." to
            "執行時核心位址與設定不相符。修正後請完整重新啟動裝置再試。",
        "The previous run failed or was interrupted. Fully reboot the device before retrying." to
            "上次執行失敗或中斷。請完整重新啟動裝置後重試。",
        "Running…" to "執行中…", "Retry after reboot" to "重新啟動後重試",
        "Root execution on this build is paused after a workqueue race caused a kernel panic." to "因 workqueue 競爭觸發核心當機，已暫停此版本的 Root 執行。",
        "Shizuku access granted" to "已授予 Shizuku 權限", "Shizuku access denied" to "Shizuku 權限遭拒",
        "Shizuku access is required for that" to "此操作需要 Shizuku 權限",
        "Starting Shizuku..." to "正在啟動 Shizuku…", "Grant Shizuku access, then press again" to "授予 Shizuku 權限後再按一次",
        "Connecting to Shizuku..." to "正在連線 Shizuku…", "Shizuku is connected" to "Shizuku 已連線",
        "Install Shizuku first" to "請先安裝 Shizuku", "Shizuku started" to "Shizuku 已啟動",
        "Finishing the Shizuku connection..." to "正在完成 Shizuku 連線…", "Shizuku did not answer" to "Shizuku 沒有回應，請查看記錄",
        "Shizuku is not installed" to "未安裝 Shizuku",
        "Grant Shizuku access, then press Download again" to "授予 Shizuku 權限後重新下載",
        "Connect Shizuku first - the profile list lives on the device" to "查看設定列表需先連線 Shizuku",
        "Stored - connect Shizuku to stage it" to "已儲存。連線 Shizuku 後可套用",
        "Grant Shizuku access, then try again" to "授予 Shizuku 權限後重試",
        "Could not bind Shizuku" to "無法連線 Shizuku，請查看記錄",
    )
}
