<div align="center">

<img src="frontend/brand-icon.png" width="96" alt="MistRDP">

# MistRDP

**繁體中文** · [English](README.en.md)

跨平台（Windows／macOS Apple Silicon）多分頁遠端桌面用戶端，使用 **Rust + Tauri v2 + 純 Rust IronRDP** 打造，並整合 **MistStream 120fps 4:4:4 低延遲串流**。
內建**零知識加密保管庫**，並可透過自己的 WebDAV 在多台裝置之間同步。

[下載](https://github.com/tommy1616/mist-rdp/releases/latest) · [快捷鍵](#快捷鍵) · [功能總覽](#功能總覽) · [自架中繼](#自架-miststream-中繼) · [安全模型](SECURITY.md)

<img src="docs/screenshots/hosts-zh-TW.png" alt="MistRDP v2 首頁：雙欄來源導覽、雙協定裝置清單與本機分享區">

</div>

## Windows 相容性提醒：MistStream 虛擬螢幕

> [!WARNING]
> 在部分 Windows 與顯示卡驅動的組合上，MistStream 的 MistVDD 虛擬螢幕與 Windows 遠端桌面（RDP）同時使用時，可能遇到顯示相容性問題。已觀察到畫面凍結及遠端工作階段失去回應。傾印顯示 Windows 遠端顯示驅動曾逾時，觸發原因與影響範圍仍在調查。
>
> 遇到類似情況，可先在 Windows 被控端的左下角 **這台電腦** 點開狀態摘要，進入 **家門密碼與進階**，取消勾選 **自動建立 MistVDD 虛擬螢幕**，重新建立連線後用實體螢幕測試。若是只能遠端管理的主機，請先保留另一種可用的登入方式。
>
> 本軟體依 [MIT 授權](LICENSE) 按現況提供，不保證在所有 Windows 版本、GPU 或驅動組合上相容。

歡迎在 [Issues](https://github.com/tommy1616/mist-rdp/issues) 分享 Windows 組建、GPU 與驅動版本，以及是否同時開啟 MistVDD 和 Windows RDP。有相容性修正、診斷改進或回歸測試，也非常歡迎提交 [Pull Request](https://github.com/tommy1616/mist-rdp/pulls)。

## 為什麼選 MistRDP

- **單一檔案、免安裝**：Windows 為可攜式 `.exe`，不需要 OpenSSL、不需要額外執行環境（使用系統內建的 WebView2）。
- **純 Rust 的 RDP 引擎 + MistStream 串流**：標準遠端桌面以 IronRDP 實作（無 C／OpenSSL 依賴）；另整合自研 MistStream（QUIC + NVENC／VideoToolbox，最高 120fps True 4:4:4），同一視窗同時管理兩種協定。
- **v2 雙欄介面與雙協定裝置清單**：左欄集中管理本機與雲端來源、這台電腦的分享開關與隱私設定，以及底列中繼狀態；右欄以等寬對齊呈現所有裝置，同一台電腦可同時存 MistStream ID 與 RDP 位址，點次要位址即可切換協定連線。
- **搜尋與快速連線合一**：單一輸入框同時支援即時篩選已存裝置與直接連線；輸入 6／8 碼數字自動走 MistStream、IP 或網域自動走 RDP，並支援 `ms://`（或 `mist://`）與 `rdp://` 前綴強制指定協定。
- **和原生 mstsc 一樣順手的快捷鍵**：`Win`、`Alt+Tab`、`Alt+F4`、`Ctrl+Esc` 都能轉送到遠端，連 `Ctrl+Alt+End`、`Ctrl+Alt+Break` 等 mstsc 專屬組合鍵都支援。
- **多分頁同時連線**：一個視窗管理多台主機，RDP 分頁顯示綠點、MistStream 分頁顯示藍點，背景分頁持續保持連線；分頁可用滑鼠中鍵直接關閉。
- **啟動免卡解鎖＋行內解鎖多保管庫**：開啟程式直接進入主頁，啟用系統鑰匙圈記憶密碼的保管庫會自動解鎖，鎖住的雲端保管庫收成單行，點「解鎖」即可原地展開密碼框。
- **保管庫零知識與自有儲存（BYOS）**：主機與密碼只以 Argon2id + AES-256-GCM 加密後存放，透過你自己的 WebDAV／NAS（Nextcloud、Synology、Apache／nginx 等）同步，不經第三方雲端，伺服器管理者也看不到密碼；支援本機與 WebDAV 跨裝置修改保管庫主密碼。
- **全域多中繼清單與自動容錯切換**：連出與被控端共用同一份本機中繼清單，自動測延遲排序挑最快節點，失敗自動改走下一台；未設定中繼時可直接以 `ms://IP` 區網直連。
- **被控端隱私保護**：Windows 被控端可快速切換連入確認／固定家門密碼，並獨立開啟鎖定本機鍵鼠、斷線自動鎖定 Windows 與連線時關閉實體螢幕（搭配 MistVDD）。
- **應用內自動更新**：在「設定 → 進階與更新」可一鍵檢查並更新（Windows、macOS），從 GitHub Releases 下載並以 SHA-256 驗證後自行替換；啟動自動檢查可在設定中關閉。自更新下載的檔案不會被 macOS 加上隔離標記，首次安裝仍需手動允許。
- **App 鎖定**：另設 App 主密碼；預設不鎖定，可設定閒置自動鎖定，**有任何遠端分頁開著就不會鎖**。
- **雙向剪貼簿、音訊、資料夾共享**：雙平台文字、圖片與檔案複製貼上（具前景視窗與分頁隔離）、遠端聲音播放、本機資料夾掛載成遠端磁碟機。
- **雙平台一致體驗**：Windows 與 macOS（Apple Silicon）共用同一套介面與功能，內建繁體中文與英文。

## 截圖

| 首頁（雙欄與雙協定清單） | 共用中繼清單與延遲測速 |
|---|---|
| <img src="docs/screenshots/hosts-zh-TW.png" alt="首頁"> | <img src="docs/screenshots/mist-relay-zh-TW.png" alt="共用中繼清單"> |
| **設定（五分類側欄與外觀主題）** | **App 鎖定** |
| <img src="docs/screenshots/settings-zh-TW.png" alt="設定"> | <img src="docs/screenshots/lock-zh-TW.png" alt="App 鎖定"> |
| **English UI（主頁）** | **English UI（設定）** |
| <img src="docs/screenshots/hosts-en.png" alt="English home"> | <img src="docs/screenshots/settings-en.png" alt="English settings"> |

> 截圖使用虛構的範例資料（RFC 5737 文件專用位址與 RFC 2606 範例網域）製作。

## 自架 MistStream 中繼

MistStream 的裝置 ID 跨網連線需要自架中繼。從 GitHub Releases 取得 MistRelay 的 Linux 套件，解壓後執行 `sudo bash ./install-linux-systemd.sh`，並在 VPS 防火牆放行 UDP 7701。[MistRelay 的部署文件](relay/README.md)說明如何驗證服務、設定系統常駐及查看管理頁。

點擊左側欄左下角的中繼狀態列（或到 **設定 → 連線與中繼 → 管理中繼**）即可開啟共用中繼清單，新增或移除 IPv4 位址或網域；省略連接埠時預設使用 UDP 7701，自訂埠可填如 `relay-a.example.com:8801`。每台電腦維護一份本機清單，連出與被控端共用；Windows 變更清單時會要求系統管理員授權，讓本機被控服務同步使用。

MistRDP 啟動以及展開中繼清單時會主動測量各節點延遲（RTT），並依延遲自動挑選最快節點；連線失敗時會依序嘗試下一個可用節點。公開版預設清單為空，不內建任何第三方中繼位址；未設中繼時，可直接在頂部輸入 `ms://` 加上區網 IP（或 `IP:埠號`）直連 MistStream 主機。舊版保管庫或主機設定內的中繼位址會在啟動時自動去重遷移至共用清單。

## 下載

到 [Releases](https://github.com/tommy1616/mist-rdp/releases/latest) 下載：

| 平台 | 檔案 |
|---|---|
| Windows x64 | `MistRDP-vX.Y.Z-windows-x64.exe`（可攜式，直接執行） |
| macOS Apple Silicon | `MistRDP-vX.Y.Z-macos-arm64.dmg` 或 `.zip` |
| MistRelay（自架中繼） | `MistRelay-vX.Y.Z-linux-x86_64.tar.gz` / `linux-arm64.tar.gz` / Windows / macOS |

> **macOS**：App 目前為臨時簽署（ad-hoc），第一次開啟請在「系統設定 → 隱私權與安全性」允許。若要在遠端內使用 `Cmd+Tab` 等系統快捷鍵，請在「隱私權與安全性 → 輔助使用」授權 MistRDP。
> **Windows**：未購買程式碼簽章憑證，SmartScreen 可能顯示提醒，請選「其他資訊 → 仍要執行」。建議核對 Release 頁面列出的 SHA-256。

## 快捷鍵

MistRDP 有兩種快捷鍵模式，可在遠端連線中按標題列右側的按鈕切換：

- **快捷鍵：遠端**（預設）：系統快捷鍵送到遠端桌面。
- **快捷鍵：本機**：`Win`、`Alt+Tab`、`Alt+F4`、`Ctrl+Esc` 等留在本機，一般輸入與輸入法仍送到遠端。

### Windows（與原生 mstsc 相同）

| 按鍵 | 功能 |
|---|---|
| `Ctrl+Alt+End` | 送出 `Ctrl+Alt+Del` 到遠端 |
| `Ctrl+Alt+Break`（`Pause`） | 切換全螢幕 |
| `Ctrl+Alt+Home` | 顯示頂部工具列（HUD） |
| `Ctrl+Alt+數字鍵 +` | 遠端畫面截圖（整個桌面） |
| `Ctrl+Alt+數字鍵 -` | 遠端畫面截圖（目前視窗） |
| `Alt+Home` | 遠端開始功能表（`Ctrl+Esc`） |
| `Alt+Delete` | 遠端視窗系統功能表（`Alt+Space`） |
| `Alt+Insert` | 依開啟順序切換遠端視窗（`Alt+Esc`） |
| `Alt+PageUp` / `Alt+PageDown` | 切換遠端程式（`Alt+Tab` / `Alt+Shift+Tab`） |
| `Pause` | 送出 Pause 鍵（不會被誤判為 NumLock） |
| `Ctrl+Alt+Tab`（遠端模式下） | 改為切換**本機**視窗（相當於本機 `Alt+Tab`） |
| `Win`、`Win+E/R/D/L`、`Alt+Tab`、`Alt+F4`、`Ctrl+Esc`、`PrintScreen` | 遠端模式下轉送到遠端 |

### macOS

| 按鍵 | 功能 |
|---|---|
| `Ctrl+Option+Esc` | 緊急切回「本機快捷鍵」 |
| `Cmd` → `Ctrl` | 可在「設定 → 連線與中繼」開啟「macOS Command 對應 Ctrl」 |
| `Ctrl+Alt+End`／`Home` | 遠端 `Ctrl+Alt+Del`／顯示工具列 |

### 介面操作

| 操作 | 功能 |
|---|---|
| 滑鼠中鍵（滾輪）點分頁 | 關閉該遠端連線 |
| 雙擊裝置列（或滑過點「連線」） | 以主要協定連線 |
| 點擊裝置列的次要位址 | 直接改用次要協定（MistStream 或 RDP）連線 |
| 滑過裝置列點 `⋯` | 對調主次協定、編輯或刪除裝置 |
| 頂部搜尋與連線列 `Enter` | 快速連線（6／8 碼自動走 MistStream、IP／網域走 RDP，可用 `ms://`、`mist://`、`rdp://` 指定） |
| 設定 → 安全與鎖定 → 立即鎖定 | 立即鎖定 App |

切換分頁或視窗失焦時，MistRDP 會自動放開 `Ctrl／Alt／Shift／Win`，避免按鍵卡在遠端。

## 功能總覽

- **雙欄主頁與統一裝置清單**：
  - 左欄來源導覽整合「全部裝置」、「最近連線」與各保管庫樹狀群組，並顯示各來源裝置數量；支援一鍵新增 WebDAV 同步來源。
  - 同一台裝置可同時儲存 MistStream ID（或區網直連位址）與 RDP 位址／埠號，隨時可對調主次協定。
  - 「最近連線」紀錄不保存任何密碼，可一鍵收藏進已解鎖的保管庫。
- **多分頁 RDP 與 MistStream**：同時連多台遠端主機，切換分頁或最小化不會中斷連線；分頁狀態點以綠色標示 RDP、藍色標示 MistStream。
- **MistStream 低延遲串流**：
  - QUIC 傳輸 + NVENC／VideoToolbox 硬體編解碼，支援最高 120fps 與 True 4:4:4 高清文字。
  - 動態畫質自適應在 NVENC 端採用線上即時重設（`nvEncReconfigureEncoder`，切換耗時 < 1 ms）與低緩衝背壓控制，弱網升降階快速平滑不卡頓。
  - 中繼連線會在確認直連 UDP 穿透成功後才切換直連，避免誤切斷線；內建自動重連機制與無殘影遠端游標。
  - 支援連入鎖定畫面時背景自動解鎖 Windows（解鎖密碼／PIN 僅加密存放於連線端保管庫，絕不寫入被控端硬碟）。
- **Windows 被控端（「這台電腦」卡片）**：
  - 單一開關安裝、啟動或停止背景被控服務，提供硬體綁定的 8 碼裝置 ID 一鍵複製（虛擬機複製衝突時可手動重產 ID）。
  - 彈窗快速切換連入策略（彈窗同意或家門密碼／僅限家門密碼／僅彈窗同意）與三項隱私保護（鎖定本機鍵鼠、斷線時鎖定 Windows、連線時關閉實體螢幕）；並可於「家門密碼與進階」設定家門密碼（Argon2id 雜湊儲存）、True 4:4:4 與 MistVDD 虛擬螢幕。
- **自動隱藏工具列（HUD）與真全螢幕**：連線中頂端工具列收成小膠囊（可釘選），支援無損／省頻寬畫質切換、聲音靜音、傳送 `Ctrl+Alt+Del`、一鍵遠端截圖（`Shift+Win+S`）、即時解析度切換與全螢幕；全螢幕隱藏自訂標題列，並與系統全螢幕保持同步。
- **動態解析度與 HiDPI 縮放**：以 `DRDYNVC` Display Control 讓遠端畫面隨視窗、Retina 或全螢幕大小自動調整並套用對應縮放比例；也可固定 1280×720 到 4K 或自訂尺寸。
- **畫質切換**：無損 32-bit 與 RemoteFX 省頻寬模式一鍵切換。
- **剪貼簿與隔離保護**：Windows 原生 OLE 與 MistStream 支援文字、圖片與檔案雙向傳輸；macOS 支援文字、PNG ↔ `CF_DIB` 圖片與檔案雙向同步。僅在選中分頁且視窗位於前景時同步，避免背景分頁或切換到其他程式時誤傳剪貼簿內容。
- **遠端聲音**：純 Rust 實作 `RDPSND` 與 `AUDIO_PLAYBACK_DVC`（PCM／ADPCM／G.711，使用 `cpal`），可依主機個別開關。
- **本機資料夾共享（RDPDR）**：桌面、下載、文件快速選項，或自訂本機路徑，掛成遠端磁碟機。
- **五分類側欄設定介面**：
  - **一般與啟動**：介面語言（繁體中文／English）、外觀主題（跟隨系統／淺色／暗黑）、開機自動啟動與系統匣常駐。
  - **連線與中繼**：RDP 快速連線預設連接埠與解析度、自簽 TLS 開關、macOS Command 對應 Ctrl、共用中繼清單管理。
  - **保管庫與同步**：本機與各 WebDAV 保管庫設定、系統鑰匙圈記憶密碼、修改保管庫主密碼、保管庫匯出／匯入與 WebDAV 連線測試。
  - **安全與鎖定**：App 主密碼、閒置自動鎖定、Touch ID 指紋解鎖（macOS）與立即鎖定。
  - **進階與更新**：GitHub Releases 應用內檢查與 SHA-256 驗證自動更新、啟動自動檢查開關與本機自動化介面設定。
- **多保管庫與主密碼變更**：
  - Argon2id + AES-256-GCM 用戶端加密、原子寫入、最多 5 份本機滾動備份；可選存系統鑰匙圈（Windows 認證管理員／macOS 鑰匙圈）；每台主機可選擇儲存密碼或連線時詢問。
  - 支援直接修改本機或 WebDAV 保管庫主密碼；遠端保管庫改密碼後，其他裝置同步時會提示輸入新密碼並自動合併未同步的本機變更。
  - 每個保管庫各自建立、改名、刪除群組；刪除後的主機移到「未分組」。
- **WebDAV 零知識同步**：
  - 可建立或連線多個 WebDAV 保管庫，並個別測試連線、手動同步或鎖定。
  - 可產生加密分享碼，對方貼上並輸入同一組保管庫密碼即可還原連線設定；是否包含 WebDAV 密碼由分享者決定。
  - App 解鎖期間，已解鎖的 WebDAV 保管庫每 10 秒同步一次，每個保管庫同一時間只跑一個同步。
  - 首次建立使用 `If-None-Match: *`，更新使用強 `ETag` 搭配 `If-Match`，版本衝突時自動重新取得並合併後重試。
  - 主機與群組皆於本機解密後合併，刪除項目保留墓碑，離線很久的裝置重新上線也不會讓已刪除資料復活。
- **本機保管庫與安全檔案位置**：
  - Windows 本機保管庫位於 `%ProgramData%\MistRDP\mist-rdp.vault.json`（若目標為空會自動複製舊版加密保管庫並保留舊檔）。
  - **App 主密碼**只以雜湊存在本機 `app-security.json`，**不會同步**到 WebDAV。
- **多語言（i18n）**：內建繁體中文與 English，在「設定 → 一般與啟動 → 語言」即時切換；新增語言只需複製 `frontend/locales/en.js` 翻譯後註冊即可，詳見[貢獻指南](CONTRIBUTING.md)。

## 零知識同步流程

```text
裝置 A (Windows) ──┐                               ┌── 裝置 B (macOS)
  Argon2id+AES-GCM │      只有加密信封              │   Argon2id+AES-GCM
  主機／群組合併   ├────────► WebDAV ◄────────────┤   主機／群組合併
  系統鑰匙圈密鑰   ┘     （伺服器永遠看不到明文）    └── 系統鑰匙圈密鑰
```

完整的密碼學與威脅模型請見 [SECURITY.md](SECURITY.md)（英文）。

## 專案結構

```text
mist-rdp/
├── .github/workflows/         # CI 與跨平台 Release 建置流程
├── crates/mist-stream/        # MistStream QUIC 串流引擎（NVENC／D3D11／VideoToolbox／自適應畫質）
├── relay/                     # MistRelay 自架中繼伺服器（Linux systemd／Windows／macOS）
├── docs/screenshots/          # README 截圖（虛構範例資料）
├── frontend/                  # Web UI（HTML / CSS / JS，無打包工具）
│   ├── index.html
│   ├── style.css
│   ├── i18n.js                # tr() 與語言切換
│   ├── locales/               # zh-TW.js、en.js 語言包
│   ├── app.js                 # 主程式、快速連線解析與 RDP 工作階段
│   ├── mist-ui.js             # MistStream 介面、這台電腦被控區與共用中繼清單
│   ├── vault-ui.js            # 多保管庫、雙協定列表、行內解鎖與同步排程
│   └── app-security.js        # App 鎖定介面
├── src-tauri/                 # Tauri v2 + IronRDP Rust 後端
│   └── src/
│       ├── main.rs            # Tauri 命令與視窗生命週期
│       ├── rdp.rs             # 多工作階段 IronRDP 引擎（畫面、音訊、剪貼簿、RDPDR）
│       ├── mist_bridge.rs     # MistStream Host／Viewer 橋接與內嵌視窗管理
│       ├── relays.rs          # 共用中繼清單、舊設定移轉與延遲探測
│       ├── vault.rs           # Argon2id + AES-256-GCM 保管庫、LWW 合併、滾動備份
│       ├── profiles.rs        # WebDAV 保管庫登錄與各自快取
│       ├── share_code.rs      # WebDAV 保管庫加密分享碼
│       ├── sync.rs            # 零知識 WebDAV 同步引擎
│       ├── app_security.rs    # App 主密碼與閒置鎖定設定
│       ├── update.rs          # GitHub Releases 檢查與 SHA-256 驗證自動更新
│       ├── ws_stream.rs       # 本機迴路 RGBA 髒矩形串流（常數時間 token 驗證）
│       ├── keyboard_hook.rs   # Windows WH_KEYBOARD_LL／macOS CGEventTap
│       ├── mac_clipboard.rs   # macOS NSPasteboard 文字、圖片與檔案同步
│       └── dib.rs             # 純 Rust BMP ↔ Windows CF_DIB 轉換
├── LICENSE                    # MIT
└── SECURITY.md                # 零知識安全模型
```

## 從原始碼建置

需求：Rust `1.94+`（stable）。Windows 使用系統內建的 WebView2；macOS 需要 Xcode Command Line Tools（`xcode-select --install`）。

```bash
cd src-tauri
cargo test --bins
cargo build --release
```

- **Windows** 產生可攜式執行檔 `src-tauri/target/release/mist-rdp.exe`。
- **macOS** 產生 `src-tauri/target/release/mist-rdp`，可包成 `.app`，或使用 `cargo tauri build` 打包。

## Release 建置

推送和程式版本相同的標籤（例如 `v0.7.13`）後，GitHub Actions 會用該標籤的公開原始碼建置 Windows x64、macOS Apple Silicon 與 MistRelay（Linux x86_64／ARM64、Windows、macOS），並在測試通過後建立含 SHA-256 校驗檔的 Release 草稿。macOS 套件採用臨時簽章，尚未經 Apple 公證。

在 **Actions → Build release → Run workflow** 手動執行時，可以測試各平台的建置及下載測試產物。

## 致謝

RDP 協定實作建立在 Devolutions 的 [IronRDP](https://github.com/Devolutions/IronRDP) 之上（`src-tauri/vendor/` 內為含一項修補的 `ironrdp-connector`，修補已以 [PR #2529](https://github.com/Devolutions/IronRDP/pull/2529) 提交上游，合併後就會移除）。

## 授權

MIT，詳見 [LICENSE](LICENSE)。
