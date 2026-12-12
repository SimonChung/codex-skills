# 需求驗證環境

依賴檢查只在啟用需求檢查技能時執行，不改其他技能的安裝或同步程序。從本技能目錄操作，需要 Python 3.10 以上及 Git。Windows 使用 `python`，macOS 或 Linux 可使用 `python3`。

| 用途 | 命令 |
|---|---|
| 日常自動檢查，缺件才裝 | `python -X utf8 scripts/ensure_tools.py --install` |
| 只查現況，不安裝 | `python -X utf8 scripts/ensure_tools.py` |
| 完整自測，不補裝 | `python -X utf8 scripts/ensure_tools.py --verify` |
| 補裝並做完整自測 | `python -X utf8 scripts/ensure_tools.py --install --verify` |

標準輸出是 JSON。結束碼 0 代表本次要求的檢查全部完成。看 `installed` 確認新裝了什麼。結束碼 1 看 `errors`，其餘成功項目仍可用。中斷或沒有有效輸出時不得宣稱成功。若同時有另一個安裝程序，等它結束再檢查。

## 如何使用回傳的環境

- `z3.python` 執行 Python 求解腳本，`z3.cli` 執行 SMT-LIB 檔。檢查器分別測試矛盾核心和無解案例。優先使用現有 Python 和同版本的 Z3 命令列，但不依賴兩者都在 PATH。
- `lean.lean` 是 Lean 執行檔，可直接檢查不需要 Mathlib 的證明。需要 Mathlib 時以 `mathlib.project` 為工作目錄，執行 `lean.lake` 指向的 Lake，依序傳入 `env`、`lean`、證明檔絕對路徑。使用回傳路徑，不假定系統預設版本。需求模型另存於任務的本機暫存目錄。
- 日常檢查比對 Lean、Lake 版本、Mathlib 與相依套件的 Git 版本，以及 Mathlib 預編譯入口。新建 Mathlib 專案時會實跑[簽核證明](approval.lean)和[完全平方公式](check_mathlib.lean)。已安裝的環境可用 `--verify` 重跑，結果見 `mathlib.proofs_checked`。證明只載入需要的實數和多項式模組。自測未涵蓋本次業務資料或 Mathlib 的所有定理。

## 補裝範圍與限制

- 缺少 [Elan](https://github.com/leanprover/elan/releases/tag/v4.5.0) 時使用 4.5.0 官方安裝檔，核對 SHA-256 後安裝到使用者的 ELAN_HOME 或預設目錄。用 Elan 並存安裝 Lean 4.36.0 與隨附的 Lake，不切換原有預設工具鏈，不修改系統 PATH。
- [Mathlib 4.36.0](https://github.com/leanprover-community/mathlib4/releases/tag/v4.36.0) 與 Lean 版本配對。先尋找技能專用專案和既有的 `Lean/Requirements`。需要補裝時，先在新目錄核對固定提交、擷取相依套件和預編譯快取，通過驗證才提供使用。首次部署需要連網及數 GB 空間。不要改動使用者專案的版本設定。
- 缺少可用的 Z3 組合時，建立專用 Python 虛擬環境。依[鎖定清單](z3-requirements.txt)從 PyPI 安裝核對雜湊的二進位套件，包含 [z3-solver](https://pypi.org/project/z3-solver/5.5.0.0/) 及該虛擬環境的 pip。不安裝到業務專案。
- Windows 使用 `%LOCALAPPDATA%\codex-skills\requirements-check`。Mathlib 專案另放在較短的 `%LOCALAPPDATA%\Lean\rc-436-*`，避免解壓時路徑過長。Unix 使用 `$XDG_DATA_HOME/codex-skills/requirements-check`，未設定時使用 `~/.local/share/codex-skills/requirements-check`。有對應的安裝檔才自動補裝。若網路、權限、處理器架構、Git 或 Python venv 支援不足，回報具體缺口。保留已完成的檢查，照常用標準函式庫做[有限情境檢查](checks.md)，不將機密需求上傳。
