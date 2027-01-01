# Galaxy TimerRoot

対応するAndroid端末で一時rootを試し、KernelSU系ドライバーを読み込むアプリです。通常再起動で一時rootは解除されます。[APKはこちら](https://github.com/ryuya0124/TimerRoot/releases/tag/v0.61.21)。

**実機確認済み:** 日本版Galaxy S26 Ultra（`SM-S948Q`、`S948QOPS1BZK6`）でKernelSU-Nextと公式KernelSUのrootシェルを確認しました。ほかの機種・ファームのプロファイルは[対応機種一覧](docs/supported-devices.md)に記載しています。プロファイル収録は実機での成功を意味しません。

## 使い方

1. 下表から**端末の経路に合うマネージャー**と[Shizuku](https://github.com/RikkaApps/Shizuku/releases)をインストールします。Shizukuを起動し、Galaxy TimerRootからの使用を許可します。
2. アプリのホーム画面で端末・ビルド・マネージャーを確認し、「一時 root を開始」を押します。準備と対応確認は実行前に行われます。
3. 成功後、選んだマネージャーの「動作中」を確認します。root権限を使うアプリ内機能には、マネージャーでGalaxy TimerRootへのSuperuser許可が必要です。

失敗後は**同じ起動中に再試行できません**。通常再起動してから試してください。ドライバーの切り替えにも通常再起動が必要です。S26 Ultra/BZK6の自動rootは停止中で、手動実行のみ対応します。

## マネージャー対応表

**現行の [Galaxy TimerRoot 0.61.21](https://github.com/ryuya0124/TimerRoot/releases/tag/v0.61.21)：** 数字はマネージャーのversionCodeです。CIリンクは該当ビルドのArtifacts欄を開きます。

| 端末の経路 | 系列 | マネージャーの配布先 | versionCode | UAPI | 同梱ドライバー |
| --- | --- | --- | ---: | ---: | ---: |
| S26 Ultra/BZK6 | KernelSU | [v3.3.2 正式版APK](https://github.com/tiann/KernelSU/releases/download/v3.3.2/KernelSU_v3.3.2_32767-release.apk) | 32767 | 7 | 32769 |
| S26 Ultra/BZK6 | KernelSU | [v3.3.2 CI（manager成果物）](https://github.com/tiann/KernelSU/actions/runs/49072491131#artifacts) | 32772 | 7 | 32769 |
| S26 Ultra/BZK6 | KernelSU-Next | [v3.5.0 通常版APK](https://github.com/KernelSU-Next/KernelSU-Next/releases/download/v3.5.0/KernelSU_Next_v3.5.0_33808-release.apk) | 33808以上 | 7 | 33808 |
| S26 Ultra/BZK6 | KernelSU-Next | [v3.5.0 spoofed版APK](https://github.com/KernelSU-Next/KernelSU-Next/releases/download/v3.5.0/KernelSU_Next_v3.5.0-spoofed_33808-release.apk) | 33808以上 | 7 | 33808 |
| [Samsungプロファイル](docs/supported-devices.md#samsung) | Samsung版KernelSU | [samsung-v2.2 APK](https://github.com/diabl0w/KernelSU/releases/download/samsung-v2.2/KernelSU_samsung-v2.2_32687-release.apk) | 32687（v2.2） | 5 | プロファイル別 |

S26 Ultraの固定経路はNext **v3.5.0以上**だけを受け付けます。表のAPKは確認したv3.5.0で、後続版は未検証です。spoofed版はランダムなパッケージ名を署名で識別します。画面で選んだ通常版／spoofed版を使用します。Samsung版 `32687` はS26 Ultra固定経路には使えません。

Samsungプロファイル経路は、収録する85件の機種・ファーム用です。`samsung-v` で始まるSamsung版マネージャーを要求し、通常版KernelSUとNextは使えません。v2.2は配布例です。個別プロファイルは端末・カーネルの一致が必要で、[QEMU確認](docs/supported-devices.md)は実機成功を示しません。

**旧TimerRoot APKを使う場合：** 現行版には次の旧Nextドライバーを同梱していません。

| TimerRoot | 系列 | マネージャーの配布先 | versionCode | UAPI | 同梱ドライバー |
| --- | --- | --- | ---: | ---: | ---: |
| [0.61.11〜0.61.16](https://github.com/ryuya0124/TimerRoot/releases/tag/v0.61.16) | KernelSU-Next | [v3.4.2 通常版APK](https://github.com/KernelSU-Next/KernelSU-Next/releases/download/v3.4.2/KernelSU_Next_v3.4.2_33355-release.apk)／[spoofed版APK](https://github.com/KernelSU-Next/KernelSU-Next/releases/download/v3.4.2/KernelSU_Next_v3.4.2-spoofed_33355-release.apk) | 33355 | 5 | 33390 |
| [0.61.11〜0.61.16](https://github.com/ryuya0124/TimerRoot/releases/tag/v0.61.16)・[0.61.0〜0.61.2](https://github.com/ryuya0124/TimerRoot/releases/tag/v0.61.2) | KernelSU-Next | [v3.4.2 CI（manager／manager-spoofed成果物）](https://github.com/KernelSU-Next/KernelSU-Next/actions/runs/49091211103#artifacts) | 33764（33763も対応） | 7 | 33763 |

旧版ごとの条件は[リリース一覧](https://github.com/ryuya0124/TimerRoot/releases)と[移植資料](docs/s948q-bzk6-port.md)を参照してください。CI成果物のダウンロードにはGitHubへのログインが必要な場合があり、保存期限があります。

## 復旧とSuSFS

S26 Ultra/BZK6では、設定の「復旧」で起動時のモジュール無効化を選べます。各モジュールに通常の `disable` ファイルを作り、削除はしません。「全モジュールを無効化」も利用できます。root起動時には、モジュールのマウント前に純正 `file_contexts` を確認して `restorecon -R /data/media` を実行します。キャッシュ一致時はOSが走査をスキップし、再走査中は画面に表示します。

Next 3.5.0以上では同梱SuSFSを読み込まず、[外部SuSFS 2.4.0-r9](https://github.com/inforcqb/susfs4ksu-for-lkm/releases/tag/v2.4.0-r9)を案内します。Galaxy S26 Ultra/BZK6では外部モジュールのロード失敗（KallRecon `NO_LAYOUT`）を確認しており、現在不安定です。[外部モジュールの調査記録](docs/s948q-bzk6-external-susfs-r9.md)も参照してください。

問題が起きたらログ画面から**ZIPを書き出し**、[Issue](https://github.com/ryuya0124/TimerRoot/issues)に添付してください。

## fork元とクレジット

GitHub上の直接のfork元は[osamaassolimany-ui/TimerRoot](https://github.com/osamaassolimany-ui/TimerRoot)です。初期アプリは[kpgc10kai由来](https://github.com/ryuya0124/TimerRoot/commit/c15112ad55e6425be549d5959acd8c7e40d05344)で、[Chillet's Laboratory](https://github.com/MVN123123123123123/chillets-laboratory)の成果も取り込んでいます。脆弱性利用コードは[YuKongA/CVE-2026-98260](https://github.com/YuKongA/CVE-2026-98260)、プロファイル機構は[rikumi/TimerRoot](https://github.com/rikumi/TimerRoot)に由来します。その他は[詳細なクレジット](docs/contributions.md)に記載しています。アプリ部分は[MIT](LICENSE)です。
