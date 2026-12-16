# Galaxy TimerRoot

Android の一時 root を試すための [Chillet's Laboratory](https://github.com/MVN123123123123123/chillets-laboratory) / TimerRoot 派生版です。Galaxy S26 Ultra 日本版 `SM-S948Q` の `S948QOPS1BZK6` に対応するプロファイルを追加しました。元プロジェクトの他機種向けプロファイルも残しています。

## 使い方

1. 対応する KernelSU または KernelSU-Next のマネージャーをインストールします。Galaxy S26 Ultra / BZK6 では、設定画面で **KernelSU 3.3.2** または **KernelSU-Next 3.4.2** を選べます。初期値は KernelSU-Next です。
2. Shizuku を起動し、Galaxy TimerRoot に使用を許可します。
3. ホーム画面で端末を確認し、**一時 root** を押します。実行前にバイナリ、端末、マネージャーを自動確認します。
4. 成功時は状態とログを確認します。SUSFS は設定で切り替えられ、初期値はオンです。すでに有効な場合、有効化ボタンは押せません。

マネージャーを切り替えて再実行する前には、端末を**通常再起動**してください。失敗後も同じ起動中には再実行できません。自動起動は初期状態で無効です。BZK6 の自動実行は引き続き停止しています。

## 対応状況

`SM-S948Q` / `S948QOPS1BZK6` では、以前の共有 worklist 経路でカーネルパニックを確認したため、その経路は停止しています。新しい PTY 所有の作業項目を使う経路では、アプリから KernelSU-Next 3.4.2 を読み込み、`su -c id` が UID 0 / `u:r:ksu:s0` を返すこと、SELinux が Enforcing に戻ることを実機確認しました。この経路は上記の型番とビルドに限定しています。

他機種の対応状況は[対応機種一覧](docs/supported-devices.md)を参照してください。既存のプロファイルを保持していますが、この派生版で全機種を実機再試験したわけではありません。

## 言語と画面

主画面と詳細設定は Kotlin と Material 3 で、操作の順番をホーム画面に表示します。Home の Device 欄に端末情報をまとめています。日本語・英語・韓国語・簡体字中国語・繁体字中国語に対応します。Galaxy 向けの準備、実行前検査、実行制御、マネージャー検査、SUSFS 制御も Kotlin です。カーネルへ作用する低レベルのコードはネイティブ実装を維持しています。

## 詳細・クレジット

- [Galaxy BZK6 の解析・実機検証](docs/s948q-bzk6-port.md)
- [インストールと操作](docs/installation.md)
- [開発とビルド](docs/building.md)
- [元プロジェクトと協力者のクレジット](docs/contributions.md)

アプリ部分は [MIT License](LICENSE) です。含まれるネイティブコードと Shizuku API のライセンスは各配布元に従います。
