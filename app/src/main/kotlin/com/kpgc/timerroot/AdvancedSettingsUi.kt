package com.kpgc.timerroot

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Button
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import java.util.Locale
import java.util.Date
import java.text.DateFormat
import org.json.JSONObject

/** The former Java advanced-settings pages, rendered as Material 3 Compose. */
object AdvancedSettingsUi {
    data class Words(val en: String, val ja: String, val ko: String, val zh: String, val tw: String)

    private fun w(en: String, ja: String, ko: String, zh: String, tw: String) =
        Words(en, ja, ko, zh, tw)

    @JvmStatic
    fun localize(context: Context, en: String, ja: String, ko: String, zh: String, tw: String): String =
        w(en, ja, ko, zh, tw).inLocale(context.resources.configuration.locales[0])

    private fun Words.inLocale(locale: Locale): String = when (locale.language) {
        "ja" -> ja
        "ko" -> ko
        "zh" -> if (locale.script == "Hant" || locale.country in listOf("TW", "HK", "MO")) tw else zh
        else -> en
    }

    @Composable
    private fun label(words: Words, locale: Locale) = Text(words.inLocale(locale))

    @Composable
    private fun heading(words: Words, locale: Locale) {
        Text(words.inLocale(locale), style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.SemiBold)
    }

    @Composable
    private fun note(words: Words, locale: Locale) {
        Text(words.inLocale(locale), style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
    }

    @Composable
    private fun section(words: Words, locale: Locale, content: @Composable () -> Unit) {
        heading(words, locale)
        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                content()
            }
        }
    }

    @Composable
    private fun action(words: Words, locale: Locale, enabled: Boolean = true, onClick: () -> Unit) {
        FilledTonalButton(onClick = onClick, enabled = enabled) { label(words, locale) }
    }

    @Composable
    private fun toggle(words: Words, detail: Words, locale: Locale, checked: Boolean,
                       onChange: (Boolean) -> Unit) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(words.inLocale(locale), style = MaterialTheme.typography.titleMedium)
                note(detail, locale)
            }
            Spacer(Modifier.width(12.dp))
            Switch(checked = checked, onCheckedChange = onChange)
        }
    }

    @Composable
    private fun indexRow(words: Words, detail: Words, locale: Locale, onClick: () -> Unit) {
        ElevatedCard(modifier = Modifier.fillMaxWidth(), onClick = onClick) {
            Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(words.inLocale(locale), style = MaterialTheme.typography.titleMedium)
                note(detail, locale)
            }
        }
    }

    @JvmStatic
    fun pageTitle(context: Context, page: String): String {
        val words = when {
            page.startsWith("picker") -> w("Choose profile", "プロファイルを選択", "프로필 선택", "选择配置", "選擇設定檔")
            page == "exploit" -> w("Exploit settings", "実行ファイル", "실행 파일", "漏洞程序", "執行檔")
            page == "profile" -> w("Profile settings", "プロファイル", "프로필", "配置文件", "設定檔")
            page == "root" -> w("Root settings", "root 設定", "루트 설정", "Root 设置", "Root 設定")
            page == "misc" -> w("Other settings", "その他", "기타", "其他", "其他")
            page == "about" -> w("About", "アプリについて", "앱 정보", "关于", "關於")
            else -> w("Advanced settings", "詳細設定", "고급 설정", "高级设置", "進階設定")
        }
        return words.inLocale(context.resources.configuration.locales[0])
    }

    @Composable
    fun Index(context: Context, onPage: (String) -> Unit) {
        val locale = context.resources.configuration.locales[0]
        categoryRow(w("Exploit settings", "実行ファイル", "실행 파일", "漏洞程序", "執行檔"),
            w("Shizuku, binary and backups", "Shizuku・バイナリ・バックアップ", "Shizuku·바이너리·백업", "Shizuku、程序与备份", "Shizuku、程式與備份"), locale) { onPage("exploit") }
        categoryRow(w("Profile settings", "プロファイル", "프로필", "配置文件", "設定檔"),
            w("Kernel profile and device mode", "カーネル設定と端末モード", "커널 프로필과 기기 모드", "内核配置与设备模式", "核心設定與裝置模式"), locale) { onPage("profile") }
        categoryRow(w("Root settings", "root 設定", "루트 설정", "Root 设置", "Root 設定"),
            w("Auto-root, SELinux and recovery", "自動起動・SELinux・復旧", "자동 루트·SELinux·복구", "自动 Root、SELinux 与恢复", "自動 Root、SELinux 與復原"), locale) { onPage("root") }
        categoryRow(w("Other settings", "その他", "기타", "其他", "其他"),
            w("Boot screen, logs and updates", "起動画面・ログ・更新", "부팅 화면·로그·업데이트", "启动画面、日志与更新", "啟動畫面、記錄與更新"), locale) { onPage("misc") }
        categoryRow(w("About", "アプリについて", "앱 정보", "关于", "關於"),
            w("Version, links and credits", "バージョン・リンク・クレジット", "버전·링크·제작진", "版本、链接与致谢", "版本、連結與致謝"), locale) { onPage("about") }
    }

    @Composable
    private fun categoryRow(words: Words, detail: Words, locale: Locale, onClick: () -> Unit) {
        ElevatedCard(modifier = Modifier.fillMaxWidth(), onClick = onClick) {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(words.inLocale(locale), style = MaterialTheme.typography.titleMedium)
                note(detail, locale)
            }
        }
    }

    @Composable
    fun Screen(context: Context, page: String, onPage: (String) -> Unit,
               onAction: (String, Boolean) -> Unit, rootAvailable: Boolean,
               profile: String, backupStatus: String, backupListJson: String,
               profileCatalogJson: String,
               updateStatus: String) {
        val locale = context.resources.configuration.locales[0]
        val act: (String) -> Unit = { onAction(it, false) }
        if (page != "index") {
            TextButton(onClick = { onPage(if (page.startsWith("picker")) "profile" else "index") }) {
                label(if (page.startsWith("picker"))
                    w("‹ Profiles", "‹ プロファイル", "‹ 프로필", "‹ 配置", "‹ 設定檔")
                    else w("‹ Settings", "‹ 設定", "‹ 설정", "‹ 设置", "‹ 設定"), locale)
            }
        }
        if (page.startsWith("picker")) {
            val list = runCatching { JSONObject(profileCatalogJson).optJSONArray("profiles") }.getOrNull()
            if (list == null) {
                note(w("Connect Shizuku to load profiles.", "プロファイルを読むには Shizuku に接続してください。", "프로필을 읽으려면 Shizuku에 연결하세요.", "连接 Shizuku 后加载配置。", "連線 Shizuku 後載入設定檔。"), locale)
                action(w("Refresh", "更新", "새로 고침", "刷新", "重新整理"), locale) { act("profile-load") }
            } else if (page == "picker") {
                action(w("Automatic selection", "自動選択", "자동 선택", "自动选择", "自動選擇"), locale) {
                    act("profile-auto"); onPage("profile")
                }
                listOf("samsung", "dirty", "other").forEach { group ->
                    val count = (0 until list.length()).count { index ->
                        val item = list.optJSONObject(index)
                        when (group) {
                            "samsung" -> item?.optBoolean("samsung") == true && item.optString("kind") != "dirty"
                            "dirty" -> item?.optString("kind") == "dirty"
                            else -> item?.optBoolean("samsung") != true && item?.optString("kind") != "dirty"
                        }
                    }
                    indexRow(when (group) {
                        "samsung" -> w("Samsung", "Samsung", "Samsung", "Samsung", "Samsung")
                        "dirty" -> w("Vendor kernels", "ベンダーカーネル", "제조사 커널", "厂商内核", "廠商核心")
                        else -> w("Other profiles", "その他のプロファイル", "기타 프로필", "其他配置", "其他設定檔")
                    }, w("$count profiles", "$count 件", "$count 개", "$count 项", "$count 項"), locale) {
                        onPage("picker-$group")
                    }
                }
            } else {
                var query by remember(page) { mutableStateOf("") }
                OutlinedTextField(value = query, onValueChange = { query = it },
                    label = { label(w("Filter", "絞り込み", "검색", "筛选", "篩選"), locale) },
                    modifier = Modifier.fillMaxWidth(), singleLine = true)
                val group = page.removePrefix("picker-")
                val entries = (0 until list.length()).mapNotNull { list.optJSONObject(it) }
                    .filter { item -> when (group) {
                        "samsung" -> item.optBoolean("samsung") && item.optString("kind") != "dirty"
                        "dirty" -> item.optString("kind") == "dirty"
                        else -> !item.optBoolean("samsung") && item.optString("kind") != "dirty"
                    } }
                    .filter { it.optString("label").contains(query, ignoreCase = true) ||
                        it.optString("name").contains(query, ignoreCase = true) ||
                        it.optString("release").contains(query, ignoreCase = true) }
                    .sortedWith(compareByDescending<JSONObject> { it.optBoolean("automatic") }
                        .thenByDescending { it.optBoolean("matches_kernel") }
                        .thenBy { it.optString("label") })
                entries.forEach { item ->
                    val name = item.optString("name")
                    indexRow(w(item.optString("label"), item.optString("label"), item.optString("label"), item.optString("label"), item.optString("label")),
                        w(item.optString("release"), item.optString("release"), item.optString("release"), item.optString("release"), item.optString("release")),
                        locale) { act("profile-select:$name"); onPage("profile") }
                }
            }
            return
        }
        when (page) {
            "index" -> {
                Index(context, onPage)
            }
            "exploit" -> {
                section(w("Shizuku access", "Shizuku 接続", "Shizuku 연결", "Shizuku 连接", "Shizuku 連線"), locale) {
                    note(w("The exploit runs through Shizuku as the shell user. Grant this app access first.",
                        "実行には Shizuku を使います。先にこのアプリへ権限を許可してください。",
                        "실행에 Shizuku를 사용합니다. 먼저 앱 접근을 허용하세요.",
                        "程序通过 Shizuku 运行。请先授权此应用。", "程式透過 Shizuku 執行。請先授權此應用。"), locale)
                    action(w("Connect Shizuku", "Shizuku に接続", "Shizuku 연결", "连接 Shizuku", "連線 Shizuku"), locale) { act("shizuku") }
                }
                section(w("Exploit binary", "実行バイナリ", "실행 바이너리", "执行程序", "執行程式"), locale) {
                    note(w("Prepare installs the bundled binary. Download gets the newest build. Change exploit lets you choose a file or URL.",
                        "準備は同梱版を配置します。ダウンロードは最新版を取得します。変更ではファイルまたは URL を選べます。",
                        "준비는 포함된 파일을 설치합니다. 다운로드는 최신 버전을 받습니다. 변경에서는 파일 또는 URL을 선택합니다.",
                        "准备安装内置程序；下载获取最新版本；更改可选择文件或 URL。",
                        "準備安裝內建程式；下載取得最新版；變更可選擇檔案或 URL。"), locale)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        action(w("Prepare", "準備", "준비", "准备", "準備"), locale) { act("prepare") }
                        action(w("Download", "ダウンロード", "다운로드", "下载", "下載"), locale) { act("download") }
                    }
                    action(w("Change exploit", "実行ファイルを変更", "실행 파일 변경", "更改执行程序", "變更執行程式"), locale) { act("change-exploit") }
                }
                section(w("Binary backups", "バイナリのバックアップ", "바이너리 백업", "程序备份", "程式備份"), locale) {
                    val backupData = runCatching { JSONObject(backupListJson) }.getOrNull()
                    val backups = backupData?.optJSONArray("backups")
                    Text(if (backupData == null)
                        w("Connect Shizuku to read backups.", "バックアップの確認には Shizuku 接続が必要です。", "백업 확인에는 Shizuku가 필요합니다.", "连接 Shizuku 后查看备份。", "連線 Shizuku 後查看備份。").inLocale(locale)
                    else if (backupData.optBoolean("present"))
                        w("Binary installed", "バイナリはインストール済み", "바이너리가 설치되어 있습니다", "程序已安装", "程式已安裝").inLocale(locale)
                    else w("No binary installed", "バイナリは未インストール", "바이너리가 설치되지 않았습니다", "未安装程序", "未安裝程式").inLocale(locale))
                    action(w("Refresh backups", "バックアップを更新", "백업 새로 고침", "刷新备份", "重新整理備份"), locale) { act("backups") }
                    if (backups != null && backups.length() > 0) {
                        for (i in 0 until backups.length()) {
                            val item = backups.optJSONObject(i) ?: continue
                            val id = item.optString("id")
                            if (id.isBlank()) continue
                            HorizontalDivider()
                            Text("${item.optLong("bytes") / 1024} KiB · sha256 ${item.optString("sha256").take(12)}")
                            action(w("Restore", "復元", "복원", "恢复", "還原"), locale) {
                                act("restore:$id")
                            }
                        }
                    } else {
                        note(w("No backups yet", "バックアップはまだありません", "아직 백업이 없습니다", "暂无备份", "尚無備份"), locale)
                    }
                }
            }
            "profile" -> {
                section(w("Device mode", "端末モード", "기기 모드", "设备模式", "裝置模式"), locale) {
                    toggle(w("Samsung mode", "Samsung モード", "Samsung 모드", "Samsung 模式", "Samsung 模式"),
                        w("DEFEX / KDP path", "DEFEX / KDP 経路", "DEFEX / KDP 경로", "DEFEX / KDP 路径", "DEFEX / KDP 路徑"), locale,
                        AutoRoot.isSamsungMode(context)) { onAction("samsung", it) }
                    action(w("Automatic detection", "自動判定", "자동 감지", "自动检测", "自動偵測"), locale) { act("samsung-auto") }
                }
                section(w("Kernel profile", "カーネルプロファイル", "커널 프로필", "内核配置", "核心設定檔"), locale) {
                    Text(profile.ifBlank { "—" }
                        .replace(" (auto)", " (${w("auto", "自動", "자동", "自动", "自動").inLocale(locale)})")
                        .replace(" (pinned)", " (${w("pinned", "固定", "고정", "固定", "固定").inLocale(locale)})"))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        action(w("Choose", "選択", "선택", "选择", "選擇"), locale) {
                            act("profile-load"); onPage("picker")
                        }
                        action(w("Automatic", "自動", "자동", "自动", "自動"), locale) { act("profile-auto") }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        action(w("Import", "読み込み", "가져오기", "导入", "匯入"), locale) { act("profile-import") }
                        action(w("Remove import", "読み込みを削除", "가져오기 제거", "删除导入", "移除匯入"), locale) { act("profile-remove") }
                    }
                    note(w("A pinned profile overrides automatic matching. A wrong profile can crash the device.",
                        "固定したプロファイルは自動照合より優先されます。誤った設定では端末がクラッシュする可能性があります。",
                        "고정 프로필이 자동 선택보다 우선합니다. 잘못된 프로필은 기기를 중단시킬 수 있습니다.",
                        "固定配置优先于自动匹配。错误配置可能使设备崩溃。", "固定設定優先於自動比對。錯誤設定可能使裝置當機。"), locale)
                }
                section(w("Force profile", "プロファイルを強制", "프로필 강제 적용", "强制配置", "強制設定"), locale) {
                    toggle(w("Force profile", "プロファイルを強制", "프로필 강제 적용", "强制配置", "強制設定"),
                        w("Run despite a kernel mismatch", "カーネルが一致しなくても実行", "커널이 맞지 않아도 실행", "内核不匹配时仍运行", "核心不相符仍執行"), locale,
                        AutoRoot.forceProfileEnabled(context)) { onAction("force-profile", it) }
                }
            }
            "root" -> {
                section(w("Auto-root", "自動 root", "자동 루트", "自动 Root", "自動 Root"), locale) {
                    toggle(w("Auto-root", "自動 root", "자동 루트", "自动 Root", "自動 Root"),
                        w("Run once per full device boot", "端末の通常起動ごとに1回実行", "기기 부팅마다 한 번 실행", "每次完整启动运行一次", "每次完整啟動執行一次"), locale,
                        AutoRoot.isEnabled(context)) { onAction("auto-root", it) }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        action(w("Run now", "今すぐ実行", "지금 실행", "立即运行", "立即執行"), locale) { act("auto-now") }
                        action(w("Install channel", "起動経路を設定", "시작 경로 설정", "设置启动通道", "設定啟動通道"), locale,
                            enabled = rootAvailable) { act("install-channel") }
                    }
                    if (!rootAvailable) note(w("Install channel requires active root.", "起動経路の設定には有効な root が必要です。", "시작 경로 설정에는 활성 루트가 필요합니다.", "设置启动通道需要已启用的 Root。", "設定啟動通道需要已啟用的 Root。"), locale)
                    action(w("Auto-root log", "自動 root のログ", "자동 루트 로그", "自动 Root 日志", "自動 Root 記錄"), locale) { act("auto-log") }
                }
                section(w("SELinux", "SELinux", "SELinux", "SELinux", "SELinux"), locale) {
                    toggle(w("Keep SELinux permissive", "SELinux を Permissive に維持", "SELinux Permissive 유지", "保持 SELinux Permissive", "維持 SELinux Permissive"),
                        w("Apply setenforce 0 after KernelSU loads", "KernelSU 読み込み後に setenforce 0 を実行", "KernelSU 로드 후 setenforce 0 실행", "KernelSU 加载后执行 setenforce 0", "KernelSU 載入後執行 setenforce 0"), locale,
                        AutoRoot.keepPermissiveEnabled(context)) { onAction("permissive", it) }
                    note(w("Off: this app does not force Permissive after KernelSU loads. The final SELinux state depends on the kernel and KernelSU.",
                        "オフなら KernelSU 読み込み後にこのアプリから Permissive を強制しません。最終状態はカーネルと KernelSU によって決まります。",
                        "끄면 KernelSU 로드 후 이 앱이 Permissive를 강제하지 않습니다. 최종 SELinux 상태는 커널과 KernelSU에 따라 달라집니다.",
                        "关闭后，此应用不会在 KernelSU 加载后强制设为 Permissive。最终 SELinux 状态取决于内核和 KernelSU。",
                        "關閉後，此應用程式不會在 KernelSU 載入後強制設為 Permissive。最終 SELinux 狀態取決於核心與 KernelSU。"), locale)
                }
                section(w("Restart", "再起動", "재시작", "重启", "重新啟動"), locale) {
                    toggle(w("Auto soft restart", "自動ソフト再起動", "자동 소프트 재시작", "自动软重启", "自動軟重啟"),
                        w("Restart Android after root succeeds", "root 成功後に Android を再起動", "루트 성공 후 Android 재시작", "Root 成功后重启 Android", "Root 成功後重新啟動 Android"), locale,
                        AutoRoot.softRestartEnabled(context)) { onAction("soft-restart", it) }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        action(w("Restart Android", "Android を再起動", "Android 재시작", "重启 Android", "重新啟動 Android"), locale) { act("restart-android") }
                        action(w("Reboot device", "端末を再起動", "기기 재시작", "重启设备", "重新啟動裝置"), locale) { act("reboot") }
                    }
                }
                section(w("Recovery", "復旧", "복구", "恢复", "復原"), locale) {
                    if (AutoRoot.isS948QBzk6()) {
                        toggle(w("Disable modules on root launch", "root 起動時にモジュールを無効化", "루트 시작 시 모듈 비활성화", "启动 Root 时禁用模块", "啟動 Root 時停用模組"),
                            w("Add disable markers before KernelSU loads. The choice stays until you turn it off.",
                                "KernelSU 読み込み前に disable マーカーを付けます。オフにするまで設定は残ります。",
                                "KernelSU를 로드하기 전에 disable 표시를 추가합니다. 끌 때까지 설정이 유지됩니다.",
                                "加载 KernelSU 前添加 disable 标记。设置将保持开启，直到手动关闭。",
                                "載入 KernelSU 前加入 disable 標記。設定會保持啟用，直到手動關閉。"), locale,
                            TimerBackendStaging.disableModulesOnLaunch(context)) {
                            onAction("disable-modules-on-launch", it)
                        }
                        HorizontalDivider()
                    }
                    note(w("Adds the disable marker to every KernelSU module. Reboot afterwards to unload running modules.",
                        "すべての KernelSU モジュールへ disable マーカーを付けます。稼働中のものを止めるには再起動してください。",
                        "모든 KernelSU 모듈에 disable 표시를 추가합니다. 실행 중인 모듈은 재부팅 후 중지됩니다.",
                        "为所有 KernelSU 模块添加 disable 标记。重启后停止已运行的模块。",
                        "為所有 KernelSU 模組加入 disable 標記。重新啟動後停止運作中的模組。"), locale)
                    Button(onClick = { act("recovery") }) { label(w("Disable all modules", "全モジュールを無効化", "모든 모듈 비활성화", "禁用所有模块", "停用所有模組"), locale) }
                }
            }
            "misc" -> {
                section(w("Boot screen", "起動画面", "부팅 화면", "启动画面", "啟動畫面"), locale) {
                    toggle(w("Boot status screen", "起動状態を表示", "부팅 상태 화면", "启动状态画面", "啟動狀態畫面"),
                        w("Show progress above the lock screen", "ロック画面上に進行状況を表示", "잠금 화면 위에 진행 상황 표시", "在锁屏上显示进度", "在鎖定畫面上顯示進度"), locale,
                        AutoRoot.bootUiEnabled(context)) { onAction("boot-ui", it) }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        action(w("Background", "背景", "배경", "背景", "背景"), locale) { act("boot-media") }
                        action(w("Preview", "プレビュー", "미리보기", "预览", "預覽"), locale) { act("boot-preview") }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        action(w("Allow overlay", "重ね合わせ許可", "오버레이 허용", "允许悬浮窗", "允許覆蓋畫面"), locale) { act("overlay") }
                        action(w("Full-screen", "全画面", "전체 화면", "全屏", "全螢幕"), locale) { act("full-screen") }
                    }
                    action(w("Clear background", "背景を削除", "배경 지우기", "清除背景", "清除背景"), locale) { act("boot-clear") }
                }
                section(w("Logs", "ログ", "로그", "日志", "記錄"), locale) {
                    note(w("Logs are kept on this device. Export creates a ZIP in Downloads; nothing is uploaded automatically.",
                        "ログは端末内に保存されます。書き出すと Downloads に ZIP を作成します。自動アップロードはしません。",
                        "로그는 기기에 저장됩니다. 내보내면 Downloads에 ZIP을 만듭니다. 자동 업로드하지 않습니다.",
                        "日志保存在设备上。导出后在下载目录生成 ZIP；不会自动上传。",
                        "記錄儲存在裝置上。匯出後於下載目錄產生 ZIP；不會自動上傳。"), locale)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        action(w("Export logs", "ログを書き出す", "로그 내보내기", "导出日志", "匯出記錄"), locale) { act("export-logs") }
                        action(w("Debug log", "デバッグログ", "디버그 로그", "调试日志", "除錯記錄"), locale) { act("debug-log") }
                    }
                }
                section(w("Updates", "更新", "업데이트", "更新", "更新"), locale) {
                    toggle(w("Check for updates", "更新を確認", "업데이트 확인", "检查更新", "檢查更新"),
                        w("Check once a day", "1日1回確認", "하루에 한 번 확인", "每天检查一次", "每天檢查一次"), locale,
                        UpdateChecker.isAutoEnabled(context)) { onAction("auto-update", it) }
                    val lastCheck = UpdateChecker.lastCheck(context)
                    Text(if (lastCheck == 0L)
                        w("Not checked yet", "まだ確認していません", "아직 확인하지 않았습니다", "尚未检查", "尚未檢查").inLocale(locale)
                    else w("Last checked", "前回の確認", "마지막 확인", "上次检查", "上次檢查").inLocale(locale)
                        + " · " + DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT, locale).format(Date(lastCheck)))
                    if (UpdateChecker.hasCachedUpdate(context)) {
                        Text(w("Update available", "更新があります", "업데이트가 있습니다", "有可用更新", "有可用更新").inLocale(locale)
                            + " · " + UpdateChecker.cachedLatestName(context))
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        action(w("Check now", "今すぐ確認", "지금 확인", "立即检查", "立即檢查"), locale) { act("check-updates") }
                        action(w("Releases", "リリース", "릴리스", "发行版", "發行版本"), locale) { act("releases") }
                    }
                }
            }
            "about" -> {
                section(w("Galaxy TimerRoot", "Galaxy TimerRoot", "Galaxy TimerRoot", "Galaxy TimerRoot", "Galaxy TimerRoot"), locale) {
                    Text("${context.packageName} · ${context.packageManager.getPackageInfo(context.packageName, 0).versionName}")
                    note(w("Temporary root for supported kernels. Source and issue tracker are on GitHub.",
                        "対応カーネル向けの一時 root ツールです。ソースと課題管理は GitHub にあります。",
                        "지원 커널용 임시 루트 도구입니다. 소스와 이슈는 GitHub에 있습니다.",
                        "适用于受支持内核的临时 Root 工具。源码和问题追踪位于 GitHub。",
                        "適用於支援核心的暫時 Root 工具。原始碼與問題追蹤位於 GitHub。"), locale)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        action(w("Releases", "リリース", "릴리스", "发行版", "發行版本"), locale) { act("releases") }
                        action(w("Report issue", "問題を報告", "문제 보고", "报告问题", "回報問題"), locale) { act("issues") }
                    }
                }
                section(w("Credits", "クレジット", "제작진", "致谢", "致謝"), locale) {
                    Text(w("Direct GitHub fork source", "GitHub 上の直接の fork 元", "GitHub의 직접 포크 원본", "GitHub 直接分叉来源", "GitHub 直接分支來源").inLocale(locale),
                        style = MaterialTheme.typography.labelLarge)
                    Text("osamaassolimany-ui/TimerRoot", style = MaterialTheme.typography.titleMedium)
                    action(w("Open fork source", "fork 元を開く", "포크 원본 열기", "打开分叉来源", "開啟分支來源"), locale) { act("fork-source") }
                    HorizontalDivider()
                    Text(w("Initial Android app: kpgc10kai. Later features and device ports: Chillet's Laboratory, with MVN123123123123123, ddiieeddii, phobochienxu, Chillet and Niko.",
                        "初期の Android アプリ: kpgc10kai。後の機能・端末対応: Chillet's Laboratory（MVN123123123123123、ddiieeddii、phobochienxu、Chillet、Niko）。",
                        "초기 Android 앱: kpgc10kai. 이후 기능과 기기 포트: Chillet's Laboratory (MVN123123123123123, ddiieeddii, phobochienxu, Chillet, Niko).",
                        "初始 Android 应用：kpgc10kai。后续功能和设备适配：Chillet's Laboratory（MVN123123123123123、ddiieeddii、phobochienxu、Chillet、Niko）。",
                        "初始 Android 應用程式：kpgc10kai。後續功能與裝置移植：Chillet's Laboratory（MVN123123123123123、ddiieeddii、phobochienxu、Chillet、Niko）。").inLocale(locale))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        action(w("First commit", "最初のコミット", "첫 커밋", "首个提交", "最初提交"), locale) { act("initial-source") }
                        action(w("Chillet's Lab", "Chillet's Lab", "Chillet's Lab", "Chillet's Lab", "Chillet's Lab"), locale) { act("chillets-source") }
                    }
                    HorizontalDivider()
                    note(w("Exploit: YuKongA. Profiles: rikumi. KernelSU and Shizuku belong to their respective projects.",
                        "脆弱性利用コード: YuKongA。プロファイル: rikumi。KernelSU と Shizuku は各プロジェクトに帰属します。",
                        "익스플로잇: YuKongA. 프로필: rikumi. KernelSU와 Shizuku는 각 프로젝트에 속합니다.",
                        "漏洞利用代码：YuKongA。配置：rikumi。KernelSU 和 Shizuku 归各自项目所有。",
                        "漏洞利用程式：YuKongA。設定檔：rikumi。KernelSU 與 Shizuku 歸各自專案所有。"), locale)
                }
            }
        }
    }
}
