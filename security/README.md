# 驗證環境與 SBOM

安裝／同步程式 `scripts/manage_skills.py` 只使用 Python 標準函式庫，另呼叫本機 Git；Windows 連結建立使用 PowerShell。安裝技能檔案不會安裝 Python 套件或變更 Codex bundled runtime。

兩個轉檔技能會在使用時載入 Microsoft MarkItDown。隔離驗證環境使用以下直接需求。

- `PyYAML==6.0.4` 供 Codex skill-creator 的 `quick_validate.py` 與 SBOM 技能的 Pub、CocoaPods 鎖檔解析使用。
- `markitdown[docx,pdf]==0.1.9`：載入既有轉檔 wrapper 所需的依賴，不啟用雲端轉檔或 OCR。

直接需求見 `requirements-validation.in`。`requirements-validation.txt` 保存隔離環境的完整版本快照，包含間接依賴與 pip。Windows x64 和 Apple Silicon Mac 的實測環境均已用 `pip freeze --all` 核對這 31 個套件。

## 重建隔離驗證環境

Windows：

```powershell
python -m venv .work/validation-venv
.work/validation-venv/Scripts/python.exe -m pip install -r security/requirements-validation.txt -r security/requirements-validation.in
.work/validation-venv/Scripts/python.exe -m pip check
.work/validation-venv/Scripts/python.exe -m unittest discover -s tests -v
.work/validation-venv/Scripts/python.exe scripts/verify_sbom.py
```

### 需求一致性檢查的外部工具

[`requirements-check`](../skills/requirements-check/references/environment.md) 的 Z3 專用虛擬環境另外驗證，不混入上述 31 個套件。自動補裝時使用 [PyPI 二進位檔版本與雜湊](../skills/requirements-check/references/z3-requirements.txt)。若已有可用的 Z3，直接沿用並以實際版本為準。重跑專用環境的 SBOM 時，將下方的 `$z3Python` 指向檢查結果中的 `z3.python`，僅在使用技能專用虛擬環境時匯出完整清單。

```powershell
$probe = python -X utf8 skills/requirements-check/scripts/ensure_tools.py | ConvertFrom-Json
$z3Python = $probe.z3.python
if (!$z3Python) { throw "Z3 unavailable" }
if ($z3Python -like '*\codex-skills\requirements-check\z3-*\Scripts\python.exe') {
    & $z3Python -m pip freeze --all --disable-pip-version-check | Set-Content .work/z3-validation.txt -Encoding ascii
} else {
    & $z3Python -c "import importlib.metadata as m; print('z3-solver==' + m.version('z3-solver'))" | Set-Content .work/z3-validation.txt -Encoding ascii
}
if ($LASTEXITCODE -ne 0) { throw "Z3 inventory failed" }
.work/validation-venv/Scripts/python.exe scripts/verify_sbom.py --requirements .work/z3-validation.txt
```

Elan 安裝檔另核對 SHA-256，Lean 與 Lake 核對執行版本，Mathlib 連同相依套件核對本機 Git 提交。Trivy 的 Python 清單不涵蓋這些原生程式、DLL 或 Lake 套件，勿從這份掃描推斷其漏洞狀態。

### macOS

在儲存庫根目錄執行。驗收時 Codex 內建 Python 3.12.14 缺少 MarkItDown，因此用該 Python 建立獨立的虛擬環境，供兩個轉檔技能共用。請將第一行換成 `load_workspace_dependencies` 傳回的 Python 路徑。首次建立時使用 `-m venv`，之後可直接用同一環境重跑。

```sh
bundled_python="/實際路徑/bin/python3"
converter_env="$HOME/.local/share/codex-skills/markitdown"
"$bundled_python" -m venv "$converter_env"
py="$converter_env/bin/python"
"$py" -m pip install -r security/requirements-validation.txt -r security/requirements-validation.in
"$py" -m pip check
"$py" -m pip freeze --all > "$converter_env/freeze.txt"
diff -u security/requirements-validation.txt "$converter_env/freeze.txt"
"$py" -B -m unittest discover -s tests -v
"$py" -B -m unittest discover -s .github/tests -p 'test_*tool_versions.py' -v
"$py" scripts/verify_sbom.py
```

實檔測試會從 `tests/fixtures/conversion/` 複製兩頁繁中 PDF 與含圖 DOCX，再執行兩個轉檔命令。驗收時這兩項必須實際執行。如需單獨重跑，可用 `"$py" -m unittest discover -s tests -p test_conversions.py -v`。

需要重新驗證技能結構時，使用該台 Codex 內建 skill-creator 的 `scripts/quick_validate.py`，對 `skills.json` 中每個資料夾執行。此驗證器不是本儲存庫的自訂技能，不複製 Codex `.system` 內容。

## 掃描流程與阻擋條件

`python scripts/verify_sbom.py` 使用本機 Docker 執行固定的 Trivy `0.76.2` 映像及多架構 digest `sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb`。只掛載必要的依賴快照及本次報告目錄，先產生 CycloneDX，再掃描 HIGH／CRITICAL；不忽略未修復漏洞，不使用忽略清單，不上傳技能內容或使用者文件。

除了檢查 scanner 回傳碼，還逐項比對 CycloneDX 的 PyPI 名稱／版本與完整快照，拒絕缺漏套件、缺掃描報告、未識別依賴生態、驗證期間快照被修改、scanner 失敗及 HIGH／CRITICAL 命中。每次在 `.work/security/<時間-識別碼>/` 保存 SBOM、JSON 報告、日誌、資料庫時間及成功或失敗摘要。

測試包含實際安裝／Git 同步行為、正常報告、High 命中、清單缺漏、缺報告及 scanner 錯誤；安全測試中的模擬輸入是驗證阻擋邏輯，不能當作真實掃描證據。正式驗證另執行真實 Trivy 掃描。

上述 CycloneDX 與漏洞數涵蓋隔離環境的固定 Python 套件。主機 OS、Python 執行檔與標準函式庫、Git、PowerShell、Codex 內建環境的其他套件、掃描器映像與其他專案均在此清單範圍之外。

初次發布的 [2026-11-10 驗證摘要](verification-20261110.json) 記錄技能結構、Windows／POSIX 測試與 31 個驗證環境套件的 SBOM 結果；另以 `urllib3==1.26.5` 真實掃描確認 High 漏洞會回傳非 0 並阻擋通過。

Trivy 0.76.2 升級後的 [2026-11-11 驗證摘要](verification-20261111.json) 記錄 macOS 上的 12 項測試、31 個固定套件的重新掃描與已知 High 套件的拒絕結果；未重新安裝完整 Windows 驗證環境，也未重跑 Windows 測試。

Windows 隔離驗證環境將 pip 從 `25.1.1` 升至 `26.3`。31 個固定套件與 CycloneDX 清單逐項相符，Trivy 的 HIGH／CRITICAL 命中為 0，90 項測試通過。詳見 [2026-11-18 驗證摘要](verification-20261118.json)。

[2026-11-22 macOS 實機驗收紀錄](verification-macos-20261122.json) 列出原有缺口、安裝與 Git 同步、兩種 Python 環境、實檔轉換、六種套件輸入的掃描結果，以及本次交付的 SBOM 和阻擋測試。

## 每週 SBOM 工具版本檢查

[Project tool versions](https://github.com/SimonChung/codex-skills/actions/workflows/sbom-tool-versions.yml) 在 GitHub-hosted Ubuntu runner 執行，排定每週一 UTC 01:00（台北 09:00）；GitHub 排程可能延遲，Mac 不需要開機。也可用 Actions 的 Run workflow 手動觸發，勾選 `dry_run` 時只預覽、不建立 Issue。

巡檢已擴充至本專案實際使用的 Trivy、Git、Python、PowerShell、Docker Engine／Desktop，以及固定的 MarkItDown、PyYAML、pip。沒有使用 Go，因此仍略過 Go。版本來源、未固定工具的發布追蹤、安全修補線索、通知去重及本機驗證方式，統一見[共用巡檢說明](../.github/SBOM_TOOL_MONITOR.md)。這是工具版本通知，不取代上方 31 個驗證環境套件的 SBOM；沒有新增 Python 第三方依賴。

## 來源

- [Microsoft MarkItDown](https://pypi.org/project/markitdown/)
- [PyYAML](https://pypi.org/project/PyYAML/)
- [Trivy Python 套件辨識](https://trivy.dev/docs/latest/coverage/language/python/)
- [GitHub Actions 排程事件](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)
- [GITHUB_TOKEN 最小權限](https://docs.github.com/en/actions/tutorials/authenticate-with-github_token)
