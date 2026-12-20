# Galaxy TimerRoot

対応する Android 端末で、一時的な root と KernelSU の読み込みを試すアプリです。端末の通常再起動で一時 root は解除されます。

**実機で確認した環境:** 日本版 Galaxy S26 Ultra（`SM-S948Q`）、ビルド `S948QOPS1BZK6`。この組み合わせで、アプリから KernelSU-Next を読み込み、root シェルが動作することを確認しています。他の端末向けプロファイルも収録していますが、この派生版ですべての端末を実機確認したわけではありません。

## できること

- 端末とカーネルの対応を確認してから、一時 root を実行
- KernelSU または KernelSU-Next のマネージャーを選択し、SUSFS の使用を設定
- Shizuku の接続、実行ログの確認、ログの書き出し
- KernelSU モジュールを一括で無効化する復旧機能

ホーム画面に操作の順番と端末情報を表示します。画面は日本語、英語、韓国語、中国語（簡体字・繁体字）に対応しています。

## ダウンロードと使い方

APK は **[リリース一覧](https://github.com/ryuya0124/TimerRoot/releases)** から入手できます。Galaxy S26 Ultra で使う場合は、端末情報の型番とビルド番号が上記と一致することを確認してください。

1. 対応する **KernelSU または KernelSU-Next のマネージャー**と **Shizuku** をインストールします。対応するマネージャーの版はアプリの設定画面に表示されます。初期選択は KernelSU-Next · UAPI 7 です。S26 Ultra の専用経路では、Nextのリリース版（`33355`、UAPI 5）とCI版（`33763–33764`、UAPI 7）を選べます。spoofed版のランダムなパッケージ名も署名で識別します。専用経路のバックエンドは同梱されており、DFRootのインストールは不要です。
2. Shizuku を起動し、Galaxy TimerRoot からの使用を許可します。
3. アプリのホーム画面で端末の状態を確認し、**「一時 root を開始」**を押します。必要な準備と対応確認は実行前に行われます。
4. 成功後はホーム画面で KernelSU の状態を確認します。アプリから root 権限を使う機能には、マネージャーで Galaxy TimerRoot への Superuser 許可が必要です。

### S26 Ultra以外のGalaxyで試す

現在のAPKにはSamsung向けの機種・ファーム別プロファイルが85件入っています。[対応機種一覧](docs/supported-devices.md#samsung)で型番とビルドを確認してください。S26 Ultra `SM-S948Q / S948QOPS1BZK6` の実機確認済み経路はそのまま維持し、それ以外はプロファイルを使うSamsungモードで試行します。

Samsungモードには [diabl0w/KernelSUのSamsung版](https://github.com/diabl0w/KernelSU)（マネージャーの版名が `samsung-v` で始まるもの）が必要です。通常版KernelSUやKernelSU-Nextは、この経路のマネージャーとしては選べません。Shizukuを接続してアプリの端末・プロファイル表示を確認すると、一致するプロファイルがない場合は実行前に止まります。

一覧の「QEMUで検証」は、対応ファームのカーネルを仮想環境で検査した意味です。実機でのroot成功を示すものではありません。試行結果はログのZIPを書き出して共有できます。SUSFSの同梱モジュールは現在 `SM-S948Q / BZK6` 専用です。

`SM-S948Q` / `S948QOPS1BZK6` では、SUSFS がオンの場合、root 成功後に自動有効化を試みます。状態はホーム画面で確認できます。v0.61.15 では、USB 設定の変更に巻き込まれないよう TimerRoot の保持プロセスを `su` 経由で移す処理を追加しました。実機での root 後の安定性はまだ検証中のため、自動有効化の初期値はオフです。調査結果は[実機ログの記録](docs/s948q-bzk6-susfs-incident.md)にまとめています。

SUSFS カードのスイッチは**自動有効化**の設定です。オフでも、root 成功後に「今すぐ有効化」から手動で読み込めます。すでに有効な場合、このボタンは押せません。権限を確認できない場合は、KernelSU マネージャーで Galaxy TimerRoot 本体の Superuser 許可を確認してください。

実行に失敗した場合、**同じ起動中には再試行できません**。端末を通常再起動してから試してください。マネージャーの切り替えにも通常再起動が必要です。Galaxy S26 Ultra / BZK6 の自動 root は停止中で、手動実行のみ対応しています。

Galaxy S26 Ultra / BZK6では、詳細設定の「復旧」から**root 起動時にモジュールを無効化**を選べます。オンの場合はKernelSU読み込み前に各モジュールへ`disable`ファイルを作り、オフに戻すまで設定を保持します。初期値はオフです。「全モジュールを無効化」ボタンは、現在のroot権限または一時rootを使って直ちに`disable`ファイルを作ります。

root起動時、モジュールのマウント前に純正SELinux設定を確認して`restorecon -R /data/media`を実行します。キャッシュが一致していればOSが走査をスキップします。再走査が必要な場合は約1分かかることがあり、実行中は画面に表示します。S26 Ultra専用経路では同梱のbootstrapを使用します。

すべての端末で、KernelSU 読み込み後に SELinux を Permissive に維持する設定はオフです。この更新では以前のオン設定も一度オフに切り替わります。必要な場合は、設定の「root 設定」から再度オンにできます。オフのときの最終的な SELinux 状態は、カーネルと KernelSU によって決まります。

問題が起きた場合は、ログ画面の **「ZIP を書き出す」**から保存し、[Issue](https://github.com/ryuya0124/TimerRoot/issues) に状況とともに添付してください。

## 対応機種

収録プロファイルと端末ごとの確認状況は[対応機種一覧](docs/supported-devices.md)を参照してください。型番だけでなく、**動作中のカーネルに対応したプロファイル**が必要です。Galaxy S26 Ultra では、上記のビルド番号との一致も確認してください。プロファイルが見つからない場合、アプリは実行を止めます。

## fork 元とクレジット

このリポジトリの **GitHub 上の直接の fork 元は [osamaassolimany-ui/TimerRoot](https://github.com/osamaassolimany-ui/TimerRoot)** です。初期の Android アプリ実装は [kpgc10kai の最初のコミット](https://github.com/ryuya0124/TimerRoot/commit/c15112ad55e6425be549d5959acd8c7e40d05344) に由来します。その後の機能や端末対応には [Chillet's Laboratory](https://github.com/MVN123123123123123/chillets-laboratory) の成果を取り込んでいます。

脆弱性利用コードの元は [YuKongA/CVE-2026-98260](https://github.com/YuKongA/CVE-2026-98260) です。プロファイル機構や一部のプロファイルは [rikumi/TimerRoot](https://github.com/rikumi/TimerRoot) に由来します。root マネージャーは [KernelSU](https://github.com/tiann/KernelSU) と [KernelSU-Next](https://github.com/rifsxd/KernelSU-Next)、実行環境は [Shizuku](https://github.com/RikkaApps/Shizuku) の各プロジェクトによるものです。その他の協力者と個別の端末対応の出典は[詳細なクレジット](docs/contributions.md)に記載しています。

アプリ部分のライセンスは [MIT](LICENSE) です。含まれる他プロジェクトのコードには、それぞれのライセンスが適用されます。
