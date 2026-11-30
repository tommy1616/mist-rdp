# MistRelay — MistStream 跨平台圖形化中繼伺服器

支援 **Windows / macOS / Linux**，單一執行檔、零相依，啟動即內建清爽管理介面與「三步驟快速部署引導」，與 MistRDP v0.3.1+（協定 v2.1）及舊版 v1 100% 相容。

## 30 秒快速開始

### Windows
1. 直接雙擊 Release 裡的 `MistRelay-vX.Y.Z-windows-x64.exe`
2. 程式會自動啟動 UDP 7701、常駐右下角系統列托盤，並自動在瀏覽器打開管理頁面 `http://127.0.0.1:7702`
3. 依首頁「三步驟快速部署」放行防火牆 UDP 7701、一鍵複製中繼位址貼入 MistRDP，按「立即執行測試」確認正常即可

### macOS (Apple Silicon)
1. 打開 Release 裡的 `MistRelay-vX.Y.Z-macos-arm64.dmg`，將 `MistRelay.app` 拖進「應用程式」並打開
2. 若首次開啟被系統提示未簽章，可在終端執行 `xattr -cr /Applications/MistRelay.app` 後重開
3. 自動啟動 UDP 7701 並打開管理頁面 `http://127.0.0.1:7702`

### Linux (桌面 / VPS 無頭伺服器)
在 GitHub Releases 選擇適合 VPS 的套件，Intel／AMD 用 `linux-x86_64`，ARM 用 `linux-arm64`。以 x86_64 為例，把檔名中的 `X.Y.Z` 換成下載的版本：

```bash
tar -xzf MistRelay-vX.Y.Z-linux-x86_64.tar.gz
cd MistRelay-vX.Y.Z-linux-x86_64
```
- **桌面環境直接試跑**：`./mist-relay`（會自動開啟管理頁面）
- **VPS 一鍵安裝開機常駐（systemd）**：
  ```bash
  sudo bash ./install-linux-systemd.sh 7701 7702
  systemctl is-active mist-relay
  curl -fsS http://127.0.0.1:7702/api/health
  ```
  在 VPS 防火牆放行 UDP 7701。若用 UFW，執行 `sudo ufw allow 7701/udp`。若供應商另設雲端防火牆，也要放行同一個 UDP 埠。TCP 7702 可維持只限本機存取
- **從自己電腦安全查看 VPS 管理介面（免對外開管理埠）**：
  ```bash
  ssh -L 7702:127.0.0.1:7702 root@你的VPS_IP
  ```
  接著在本機瀏覽器打開 `http://127.0.0.1:7702` 即可管理！

## 在 MistRDP 使用自己的中繼

1. 在被控的 Windows 電腦開啟 MistStream 的「家門密碼與進階」，在「自訂中繼伺服器」填 VPS 的公網 IPv4 或網域，例如 `203.0.113.10` 或 `relay.example.com`
2. 在連線端新增或編輯 MistStream 主機，填入裝置 ID，再把「自訂中繼伺服器」填成同一個地址
3. 被控端顯示「連線就緒」後，從另一個網路用裝置 ID 連線，確認公網 UDP 可達

MistRDP 0.6.3 起，省略連接埠會使用 UDP 7701，自訂埠請寫成 `relay.example.com:8801`。較舊的 MistRDP 請填完整的 `IPv4:連接埠`。上述 IP 和網域是文件範例

## 常用指令參數
```bash
mist-relay --port 7701 --web-bind 127.0.0.1 --web-port 7702 --data-dir /var/lib/mist-relay
mist-relay --headless --port 7701            # 無頭背景執行
mist-relay 7701 /root/owners.json            # 100% 相容舊版 mist-relay.js 參數
```

## 安全預設
- 管理介面預設只監聽 `127.0.0.1`（本機）
- 若需將管理介面設為 `0.0.0.0` 開放遠端存取，系統會**強制要求設定至少 8 碼管理密碼**（PBKDF2-HMAC-SHA256 雜湊存檔 + 登入錯誤 5 次鎖定 + CSRF 標頭保護）
- 所有 API、畫面與日誌絕不回傳裝置 `host_secret`
