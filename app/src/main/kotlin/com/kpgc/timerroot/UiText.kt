package com.kpgc.timerroot

import android.content.Context

/** Text emitted by the legacy Java screens and background service. Keep raw logs in English. */
object UiText {
    private data class Words(val ja: String, val ko: String, val zh: String, val tw: String)
    private fun w(ja: String, ko: String, zh: String, tw: String) = Words(ja, ko, zh, tw)
    private val exact = mapOf(
        "A check is already running" to w("確認中です", "이미 확인 중입니다", "正在检查", "正在檢查"),
        "A restore is already running" to w("復元中です", "이미 복원 중입니다", "正在恢复", "正在還原"),
        "Another install is running" to w("別のインストールが進行中です", "다른 설치가 진행 중입니다", "另一个安装正在进行", "另一項安裝正在進行"),
        "No browser available" to w("ブラウザーを開けません", "브라우저를 열 수 없습니다", "无法打开浏览器", "無法開啟瀏覽器"),
        "No file picker available" to w("ファイル選択画面を開けません", "파일 선택기를 열 수 없습니다", "无法打开文件选择器", "無法開啟檔案選擇器"),
        "Bind the service first" to w("先にサービスへ接続してください", "먼저 서비스에 연결하세요", "请先连接服务", "請先連線服務"),
        "bind the service first" to w("先にサービスへ接続してください", "먼저 서비스에 연결하세요", "请先连接服务", "請先連線服務"),
        "Downloading..." to w("ダウンロード中…", "다운로드 중…", "下载中…", "下載中…"),
        "Installing..." to w("インストール中…", "설치 중…", "安装中…", "安裝中…"),
        "Exploit installed" to w("実行ファイルをインストールしました", "실행 파일을 설치했습니다", "已安装运行文件", "已安裝執行檔"),
        "Binary restored" to w("バイナリを復元しました", "바이너리를 복원했습니다", "已恢复二进制文件", "已還原二進位檔"),
        "Enter an http(s) URL" to w("http(s) の URL を入力してください", "http(s) URL을 입력하세요", "请输入 http(s) URL", "請輸入 http(s) URL"),
        "Could not read the binary" to w("バイナリを読み取れません", "바이너리를 읽을 수 없습니다", "无法读取二进制文件", "無法讀取二進位檔"),
        "That file is not an ELF binary" to w("選択したファイルは ELF バイナリではありません", "선택한 파일은 ELF 바이너리가 아닙니다", "所选文件不是 ELF 二进制文件", "所選檔案不是 ELF 二進位檔"),
        "Preparation stopped; see the log" to w("準備が停止しました。ログを確認してください", "준비가 중단되었습니다. 로그를 확인하세요", "准备已停止，请查看日志", "準備已停止，請查看日誌"),
        "Samsung mode needs a matching Samsung kernel profile" to w("Samsung モードには対応するカーネルプロファイルが必要です", "Samsung 모드에는 일치하는 커널 프로필이 필요합니다", "Samsung 模式需要匹配的内核配置文件", "Samsung 模式需要相符的核心設定檔"),
        "Could not read the profile list" to w("プロファイル一覧を読み取れません", "프로필 목록을 읽을 수 없습니다", "无法读取配置文件列表", "無法讀取設定檔清單"),
        "Automatic profile selection" to w("プロファイルを自動選択します", "프로필을 자동 선택합니다", "自动选择配置文件", "自動選擇設定檔"),
        "Stored, but the profile could not be staged" to w("保存しましたが、プロファイルを準備できませんでした", "저장했지만 프로필을 준비할 수 없습니다", "已保存，但无法准备配置文件", "已儲存，但無法準備設定檔"),
        "Restarting Android..." to w("Android を再起動中…", "Android 재시작 중…", "正在重启 Android…", "正在重新啟動 Android…"),
        "rebooting" to w("端末を再起動中…", "기기 재부팅 중…", "正在重启设备…", "正在重新啟動裝置…"),
        "Display over other apps is already allowed" to w("他のアプリの上に表示する権限は許可済みです", "다른 앱 위에 표시 권한이 이미 허용되었습니다", "悬浮窗权限已授予", "懸浮視窗權限已授予"),
        "Could not open the overlay settings" to w("重ねて表示する設定を開けません", "오버레이 설정을 열 수 없습니다", "无法打开悬浮窗设置", "無法開啟懸浮視窗設定"),
        "Full-screen notifications are always allowed before Android 14" to w("Android 14 より前では全画面通知は常に許可されます", "Android 14 이전에는 전체 화면 알림이 항상 허용됩니다", "Android 14 以前始终允许全屏通知", "Android 14 以前一律允許全螢幕通知"),
        "Full-screen notification access is already allowed" to w("全画面通知は許可済みです", "전체 화면 알림이 이미 허용되었습니다", "全屏通知权限已授予", "全螢幕通知權限已授予"),
        "Could not open the full-screen notification settings" to w("全画面通知の設定を開けません", "전체 화면 알림 설정을 열 수 없습니다", "无法打开全屏通知设置", "無法開啟全螢幕通知設定"),
        "Could not open the boot screen" to w("起動画面を開けません", "부팅 화면을 열 수 없습니다", "无法打开启动画面", "無法開啟啟動畫面"),
        "Boot background cleared" to w("起動時の背景を削除しました", "부팅 배경을 삭제했습니다", "已清除启动背景", "已清除啟動背景"),
        "No boot background set" to w("起動時の背景は設定されていません", "설정된 부팅 배경이 없습니다", "未设置启动背景", "未設定啟動背景"),
        "Boot background set" to w("起動時の背景を設定しました", "부팅 배경을 설정했습니다", "已设置启动背景", "已設定啟動背景"),
        "Could not read the profile" to w("プロファイルを読み取れません", "프로필을 읽을 수 없습니다", "无法读取配置文件", "無法讀取設定檔"),
        "Could not read the selected file" to w("選択したファイルを読み取れません", "선택한 파일을 읽을 수 없습니다", "无法读取所选文件", "無法讀取所選檔案"),
        "Could not save the boot background" to w("起動時の背景を保存できません", "부팅 배경을 저장할 수 없습니다", "无法保存启动背景", "無法儲存啟動背景"),
        "Get root first - Install channel needs a root shell or KernelSU" to w("インストールには先に root 権限が必要です", "설치하려면 먼저 root 권한이 필요합니다", "安装前需要 Root 权限", "安裝前需要 Root 權限"),
        "Could not create the ADB key" to w("ADB キーを作成できません", "ADB 키를 만들 수 없습니다", "无法创建 ADB 密钥", "無法建立 ADB 金鑰"),
        "Could not clear SELinux - reboot and retry" to w("SELinux を解除できません。再起動して再試行してください", "SELinux를 해제할 수 없습니다. 재부팅 후 다시 시도하세요", "无法解除 SELinux，请重启后重试", "無法解除 SELinux，請重新啟動後重試"),
        "Could not get a root shell - reboot and retry" to w("root シェルを取得できません。再起動して再試行してください", "root 셸을 얻을 수 없습니다. 재부팅 후 다시 시도하세요", "无法获取 Root Shell，请重启后重试", "無法取得 Root Shell，請重新啟動後重試"),
        "Channel installed - reboot to test auto-root" to w("自動 root 経路を設置しました。再起動して確認してください", "자동 root 경로를 설치했습니다. 재부팅하여 확인하세요", "已安装自动 Root 通道，请重启验证", "已安裝自動 Root 通道，請重新啟動驗證"),
        "Channel installed - authorize the ADB key once" to w("自動 root 経路を設置しました。ADB キーを一度許可してください", "자동 root 경로를 설치했습니다. ADB 키를 한 번 허용하세요", "已安装自动 Root 通道，请允许一次 ADB 密钥", "已安裝自動 Root 通道，請允許一次 ADB 金鑰"),
        "Could not write the persistent property" to w("永続プロパティを書き込めません", "영구 속성을 쓸 수 없습니다", "无法写入持久属性", "無法寫入持久屬性"),
        "Install channel failed" to w("自動 root 経路の設置に失敗しました", "자동 root 경로 설치에 실패했습니다", "安装自动 Root 通道失败", "安裝自動 Root 通道失敗"),
        "Auto-root started" to w("自動 root を開始しました", "자동 root를 시작했습니다", "已启动自动 Root", "已啟動自動 Root"),
        "Could not start auto-root" to w("自動 root を開始できません", "자동 root를 시작할 수 없습니다", "无法启动自动 Root", "無法啟動自動 Root"),
        "Building the log bundle..." to w("ログをまとめています…", "로그 묶음을 만드는 중…", "正在打包日志…", "正在整理日誌…"),
        "The bundle is not shareable on this device" to w("この端末ではログを共有できません", "이 기기에서는 로그를 공유할 수 없습니다", "此设备无法分享日志", "此裝置無法分享日誌"),
        "No app to share with" to w("共有先のアプリがありません", "공유할 앱이 없습니다", "没有可用于分享的应用", "沒有可供分享的應用程式"),
        "Root ready" to w("root の準備ができました", "root 준비 완료", "Root 已就绪", "Root 已就緒"),
        "Auto-root failed" to w("自動 root に失敗しました", "자동 root 실패", "自动 Root 失败", "自動 Root 失敗"),
        "Auto-root is off" to w("自動 root はオフです", "자동 root가 꺼져 있습니다", "自动 Root 已关闭", "自動 Root 已關閉"),
        "Jailbreak mode ready" to w("KernelSU の準備ができました", "KernelSU 준비 완료", "KernelSU 已就绪", "KernelSU 已就緒"),
        "Root shell ready" to w("root シェルの準備ができました", "root 셸 준비 완료", "Root Shell 已就绪", "Root Shell 已就緒"),
        "KernelSU late-loaded; su works in u:r:ksu:s0." to w("KernelSU を読み込みました。su が使用できます。", "KernelSU를 로드했습니다. su를 사용할 수 있습니다.", "已加载 KernelSU，可使用 su。", "已載入 KernelSU，可使用 su。"),
        "starting Shizuku over the local ADB channel..." to w("ローカル ADB 経由で Shizuku を起動中…", "로컬 ADB로 Shizuku 시작 중…", "正在通过本地 ADB 启动 Shizuku…", "正在透過本機 ADB 啟動 Shizuku…"),
        "restarting to receive the Shizuku binder..." to w("Shizuku に接続するため Android を再起動中…", "Shizuku 연결을 위해 Android 재시작 중…", "正在重启 Android 以连接 Shizuku…", "正在重新啟動 Android 以連線 Shizuku…"),
        "binding the shell user service..." to w("シェルサービスへ接続中…", "셸 서비스에 연결 중…", "正在连接 Shell 服务…", "正在連線 Shell 服務…"),
        "re-attaching to the KernelSU stage..." to w("KernelSU の処理に再接続中…", "KernelSU 작업에 다시 연결 중…", "正在重新连接 KernelSU 操作…", "正在重新連線 KernelSU 作業…"),
        "running the Samsung chain..." to w("Samsung 向けの処理を実行中…", "Samsung용 작업 실행 중…", "正在运行 Samsung 流程…", "正在執行 Samsung 流程…"),
        "loading KernelSU..." to w("KernelSU を読み込み中…", "KernelSU 로드 중…", "正在加载 KernelSU…", "正在載入 KernelSU…"),
        "restarting Android to load modules..." to w("モジュールの読み込みのため Android を再起動中…", "모듈을 로드하기 위해 Android 재시작 중…", "正在重启 Android 以加载模块…", "正在重新啟動 Android 以載入模組…"),
        "completed" to w("完了", "완료", "已完成", "已完成"),
        "unlock and open Galaxy TimerRoot to retry" to w("ロック解除後、Galaxy TimerRoot を開いて再試行してください", "잠금 해제 후 Galaxy TimerRoot를 열어 다시 시도하세요", "解锁后打开 Galaxy TimerRoot 重试", "解鎖後開啟 Galaxy TimerRoot 重試"),
        "waiting for the boot…" to w("起動待ち…", "부팅 대기 중…", "等待启动…", "等待啟動…"),
        "Turn off" to w("オフにする", "끄기", "关闭", "關閉"),
        "Hide" to w("隠す", "숨기기", "隐藏", "隱藏"),
        "Status" to w("状態", "상태", "状态", "狀態"),
        "Stop" to w("停止", "중지", "停止", "停止"),
        "Auto-root" to w("自動 root", "자동 root", "自动 Root", "自動 Root"),
        "Boot status screen" to w("起動時の状態画面", "부팅 상태 화면", "启动状态画面", "啟動狀態畫面"),
        "Boot-time root attempt state" to w("起動時の root 試行状態", "부팅 시 root 시도 상태", "启动时 Root 尝试状态", "啟動時 Root 嘗試狀態"),
        "Shows the auto-root progress over the lock screen" to w("ロック画面上に自動 root の進行状況を表示", "잠금 화면 위에 자동 root 진행 상황 표시", "在锁屏上显示自动 Root 进度", "在鎖定畫面上顯示自動 Root 進度"),
        "preparing..." to w("準備中…", "준비 중…", "准备中…", "準備中…"),
        "restored" to w("復旧しました", "복구됨", "已恢复", "已還原"),
        "Already ran this boot." to w("この起動中は実行済みです", "이번 부팅에서 이미 실행했습니다", "本次启动已执行", "本次啟動已執行"),
        "Enable it in Galaxy TimerRoot first." to w("先に Galaxy TimerRoot で有効化してください", "먼저 Galaxy TimerRoot에서 활성화하세요", "请先在 Galaxy TimerRoot 中启用", "請先在 Galaxy TimerRoot 中啟用"),
        "Auto-root is off for future boots" to w("次回以降の自動 root をオフにしました", "이후 부팅 시 자동 root를 껐습니다", "已关闭后续启动的自动 Root", "已關閉後續啟動的自動 Root"),
        "Unlocked. This screen stays open until the exploit finishes." to w("ロック解除済みです。処理が終わるまでこの画面を表示します。", "잠금 해제됨. 작업이 끝날 때까지 이 화면을 표시합니다.", "已解锁。此画面将在操作完成前保持显示。", "已解鎖。此畫面會顯示至作業完成。"),
        "Unlocked. Tap Hide or it closes itself." to w("ロック解除済みです。「隠す」を押すか、自動で閉じるまでお待ちください。", "잠금 해제됨. 숨기기를 누르거나 자동으로 닫힐 때까지 기다리세요.", "已解锁。点按隐藏或等待自动关闭。", "已解鎖。點按隱藏或等待自動關閉。"),
        "Tap Hide to return to the lock screen (needed for a Password or biometric unlock)" to w("「隠す」を押すとロック画面に戻ります。パスワードや生体認証に必要です。", "숨기기를 누르면 잠금 화면으로 돌아갑니다. 암호나 생체 인증에 필요합니다.", "点按隐藏以返回锁屏，便于密码或生物识别解锁。", "點按隱藏以返回鎖定畫面，方便密碼或生物辨識解鎖。"),
    )

    private val prefixes = mapOf(
        "Using " to w("使用中：", "사용 중: ", "正在使用：", "使用中："),
        "Imported " to w("インポートしました：", "가져옴: ", "已导入：", "已匯入："),
        "Profile refused: " to w("プロファイルを使用できません：", "프로필을 사용할 수 없음: ", "配置文件被拒绝：", "設定檔遭拒絕："),
        "KernelSU loaded: " to w("KernelSU を読み込みました：", "KernelSU 로드됨: ", "KernelSU 已加载：", "KernelSU 已載入："),
        "KernelSU failed: " to w("KernelSU に失敗しました：", "KernelSU 실패: ", "KernelSU 失败：", "KernelSU 失敗："),
        "Exploit stopped: " to w("root 処理が停止しました：", "root 작업 중단: ", "Root 操作已停止：", "Root 作業已停止："),
        "Exploit did not start: " to w("root 処理を開始できません：", "root 작업을 시작할 수 없음: ", "无法启动 Root 操作：", "無法啟動 Root 作業："),
        "reboot failed: " to w("再起動に失敗しました：", "재부팅 실패: ", "重启失败：", "重新啟動失敗："),
        "auto-root is running · " to w("自動 root 実行中 · ", "자동 root 실행 중 · ", "自动 Root 运行中 · ", "自動 Root 執行中 · "),
        "starting Shizuku early (try " to w("Shizuku を起動中（試行 ", "Shizuku 시작 중 (시도 ", "正在启动 Shizuku（尝试 ", "正在啟動 Shizuku（嘗試 "),
        "retrying KernelSU (" to w("KernelSU を再試行中（", "KernelSU 재시도 중 (", "正在重试 KernelSU（", "正在重試 KernelSU（"),
        "loading KernelSU... " to w("KernelSU を読み込み中… ", "KernelSU 로드 중… ", "正在加载 KernelSU… ", "正在載入 KernelSU… "),
    )

    private fun render(context: Context, words: Words): String {
        val locale = context.resources.configuration.locales[0]
        return when (locale.language) {
            "ja" -> words.ja
            "ko" -> words.ko
            "zh" -> if (locale.script == "Hant" || locale.country in listOf("TW", "HK", "MO")) words.tw else words.zh
            else -> ""
        }
    }

    private fun hasLocalizedScript(raw: String): Boolean = raw.any {
        it in '\u3040'..'\u30ff' || it in '\u3400'..'\u9fff' || it in '\uac00'..'\ud7af'
    }

    @JvmStatic fun display(context: Context, raw: String): String {
        if (context.resources.configuration.locales[0].language !in listOf("ja", "ko", "zh")) return raw
        exact[raw]?.let { return render(context, it) }
        prefixes.entries.firstOrNull { raw.startsWith(it.key) }?.let {
            return render(context, it.value) + raw.removePrefix(it.key)
        }
        return raw
    }

    /** Unknown backend text stays in the log; the toast remains understandable. */
    @JvmStatic fun toast(context: Context, raw: String): String {
        if (raw.startsWith("Exploit did not start: ") || raw.startsWith("Exploit stopped: ") ||
            raw.startsWith("KernelSU failed: ") || raw.startsWith("Profile refused: ") ||
            raw.startsWith("reboot failed: ")) {
            if (context.resources.configuration.locales[0].language !in listOf("ja", "ko", "zh")) return raw
            val prefix = prefixes.entries.first { raw.startsWith(it.key) }
            return render(context, prefix.value) + render(context, w(
                "詳細はログを確認してください", "자세한 내용은 로그를 확인하세요", "详情请查看日志", "詳情請查看日誌"))
        }
        val translated = display(context, raw)
        if (translated != raw || context.resources.configuration.locales[0].language !in listOf("ja", "ko", "zh") ||
            hasLocalizedScript(raw)) return translated
        return render(context, w("詳細はログを確認してください", "자세한 내용은 로그를 확인하세요", "详情请查看日志", "詳情請查看日誌"))
    }

    /** A background status may contain raw exploit output. The raw text stays in the log. */
    @JvmStatic fun status(context: Context, raw: String): String {
        val translated = display(context, raw)
        if (translated != raw || context.resources.configuration.locales[0].language !in listOf("ja", "ko", "zh") ||
            hasLocalizedScript(raw)) return translated
        return render(context, w("詳細はアプリのログを確認してください", "자세한 내용은 앱 로그를 확인하세요", "详情请查看应用日志", "詳情請查看應用程式日誌"))
    }
}
