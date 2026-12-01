# M08 kbuild検証レポート

**カーネル**: `6.1.157-android14-11-g14047afecd8b-ab16012876`
**ソースcommit**: `14047afecd8b` (android14-6.1 branch)
**デバイス**: FCNT arrows Alpha (M08) — MediaTek Dimensity 8300 (mt6897)
**日付**: 2026-12-01

## 検証手法

バイナリ（GKI Image kallsyms + 逆アセンブリ）とカーネルソースコード（android.googlesource.com commit 14047afecd8b）の両面から全kbuild値を検証。

## kbuildプロファイル

```c
static const struct kbuild kbuild_6_1_157_android14_11_g14047afecd8b_ab16012876 = {
    "6.1.157-android14-11-g14047afecd8b-ab16012876",
    0xffffffc008192b38ULL, 0x192b38ULL, 0xab948ULL,
    0xffffffc00a25b8a8ULL, 0xffffffc00a00ae10ULL, 0xffffffc00a030828ULL, 0xffffffc00a030780ULL,
    0xffffffc00a032098ULL, 0xffffffc00a031aa8ULL,
    0xffffffc00a01d080ULL,
    0x838ULL, 0xb0ULL, 0xc0ULL, 0x108ULL, 0x12c0ULL, 0x16c0ULL, 0x4U, 0x0U,
};
```

## 検証結果

### 構造体レイアウト（ソースレベル検証）

| 項目 | 値 | 検証方法 | 結果 |
|------|-----|---------|------|
| struct cred サイズ | 0xb0 (176B) | cred.h: CONFIG_KEYS=y, DEBUG_CREDENTIALS=n | OK |
| cred アロケーションサイズ | 0xc0 (192B) | HWCACHE_ALIGN → 次の64B境界 | OK |
| cred_uid_off | 4 | atomic_t usage(4B) → uid at +4 | OK |
| off_task_cred | 0x838 | commit_creds逆アセンブリ: LDR X0,[X1,#0x838] | OK |
| kernel_cap_t | 8B (u32×2) | capability.h: _KERNEL_CAPABILITY_U32S=2 | OK |
| FULLCAP | 0x1ffffffffff | CAP_LAST_CAP=40, cap[2]={~0,0x1FF} | OK |
| CONFIG_RANDSTRUCT | 無効 | defconfig + Kconfig.hardening確認 | OK |

### SELinux（ソースレベル検証）

| 項目 | 値 | 検証方法 | 結果 |
|------|-----|---------|------|
| selinux_cred_off | 0 | lsm_set_blob_size(): SELinuxが最初のcred blob | OK |
| task_security_struct | 24B (u32×6) | objsec.h: osid,sid,exec_sid,create_sid,keycreate_sid,sockcreate_sid | OK |
| CONFIG_LSM順序 | SELinux最初のcred provider | security/Kconfig + 各LSMのcred blob有無 | OK |
| Landlock cred blob | 未コンパイル | kallsymsに弱いsyscall stubのみ3個 | OK |

**SELinux cred offset=0 の証明:**
- `security/security.c` の `lsm_set_blob_size()` は各LSMのサイズフィールドをオフセットに上書きする
- CONFIG_LSM順序: landlock,lockdown,yama,loadpin,safesetid,integrity,selinux,...
- SELinuxより前のLSMでcred blobを持つものは存在しない:
  - safesetid: cred blobなし
  - yama: cred blobなし
  - loadpin: cred blobなし
  - integrity: cred blobなし
  - Landlock: ソースにはcred blobあるが CONFIG_SECURITY_LANDLOCK 未コンパイル

### データアドレス（kallsyms抽出）

| シンボル | アドレス | 結果 |
|---------|---------|------|
| selinux_state | 0xffffffc00a25b8a8 | OK |
| panic_on_warn | 0xffffffc00a00ae10 | OK |
| root_user | 0xffffffc00a030828 | OK |
| init_user_ns | 0xffffffc00a030780 | OK |
| init_ucounts | 0xffffffc00a032098 | OK |
| init_groups | 0xffffffc00a031aa8 | OK |
| kptr_restrict | 0xffffffc00a01d080 | OK |

### コードサイト（逆アセンブリ検証）

| 項目 | 値 | 結果 |
|------|-----|------|
| static_timer_site | 0xffffffc008192b38 | OK |
| timer_site_low21 | 0x192b38 | OK |
| copy_process_low21 | 0xab948 | OK |

### 書き込み安全性

| 操作 | 巻き添え影響 | 結果 |
|------|-------------|------|
| panic_on_warn -7書き込み | warn_limitのみ（無害） | OK |
| selinux_state -7書き込み | BSS padding(0)のみ（無害） | OK |

### カーネル設定

| 項目 | 値 | 結果 |
|------|-----|------|
| VA_BITS | 39 | OK |
| CONFIG_KEYS | =y (157個のkey関連シンボル) | OK |
| CONFIG_DEBUG_CREDENTIALS | 無効 | OK |
| CONFIG_RANDOMIZE_BASE | =y (KASLR有効) | OK |
| MODULE_SIG_PROTECT | =y (SIG_FORCEなし → sig_enforce=false) | OK |

## 重要な技術的知見

### panic_on_warn=1
M08はpanic_on_warn=1で動作。任意のカーネルWARNがpanicを引き起こすため、exploit前にゼロ化が必須。

### cred偽装（mode=2）
rb_eraseがfake credの先頭24バイトを破壊するため、rb_node領域（offset 0x00-0x17）はcredのusage/uid/gid/suid/sgidに重なる。これらはexploit成功後にsetresuid(0,0,0)で上書きされるため問題ない。

### KernelSUロード
MODULE_SIG_PROTECT=yだがMODULE_SIG_FORCE=nのため、sig_enforce=falseでデフォルト起動。finit_module()にMODULE_INIT_IGNORE_MODVERSIONS | MODULE_INIT_IGNORE_VERMAGICフラグを渡すことで未署名モジュールをロード可能。

### 物理アドレス探索
mt6897のDRAMは物理アドレス0x40000000に配置。kimg_to_lm()でイメージVAからリニアマップアドレスに変換し、CONFIG_STRICT_KERNEL_RWXを回避して書き込みを行う。

## 結論

全27項目がバイナリ・ソースの両面で検証パス。"load"モード（KernelSUロード）と"setuid"モード（cred偽装→root）の両方が正しく動作する見込み。
