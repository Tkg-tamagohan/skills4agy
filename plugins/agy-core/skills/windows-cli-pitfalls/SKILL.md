---
name: windows-cli-pitfalls
description: Windows 上の PowerShell と Git Bash におけるシェル罠と回避策。セッション非永続性、UTF-8 と cp932 文字コード、PowerShell 5.1 構文と外部コマンド引用符剥離、.NET 例外展開、PSModulePath 汚染、Git Bash と %TEMP% 差異を扱い、Windows でコマンドやスクリプトを組むときに使用する。
---

# Windows CLI の文字コードとシェルの罠

Windows 上の `run_command` は既定で PowerShell 5.1 で動作し、スクリプトによっては Git Bash も併用される。
定型罠（裸の `curl`、外部コマンド引数の `~/`、ネイティブ出力への `Select-Object -First`、`>` や `Set-Content -Encoding UTF8`、`gh pr --body` 直渡し）は `pretool_guard.py` が即時案内するため、本スキルではフックで捕捉できない構文、文字コード、ランタイム固有の罠と回避策をまとめる。
詳細な NG / OK コード例と `scratch/inspect_pr.py` の雛形は [references/ps51-examples.md](references/ps51-examples.md) を参照する。

## 責任範囲の境界

- 本スキルは AGY の `run_command`（PowerShell）およびローカルスクリプト実行における文字コード、クォート、シェル構文、`.NET` / モジュール環境の罠を扱う。

## セッション非永続性、PowerShell 5.1 構文、および実行ポリシー

- `run_command` は呼び出しごとに新セッションとなるため、ディレクトリ移動や環境変数設定は同一コマンド内で `;` 区切りの `$env:VAR="val"; ...` とする（`&&` や Bash 形式 `VAR=val cmd` は PowerShell 5.1 で失敗する）。
- 実行ポリシーが `Restricted` 等の環境で `pnpm` 等の `.ps1` ラッパーが拒否されるときは `pnpm.cmd` のように `.cmd` シムを明示する。
- PowerShell は外部コマンド引数のワイルドカード（`scripts/*.py`）を展開しないため、`(Get-ChildItem scripts\*.py).FullName` を使うかコマンド側の探索機能を使う。

## Python UTF-8 モードとパイプ文字化け

- Windows の Python はロケールが cp932 既定のため、`$env:PYTHONUTF8="1"; $env:PYTHONIOENCODING="utf-8"` を設定して実行する。
- PowerShell 5.1 はパイプラインへ文字列を渡す際に `$OutputEncoding`（既定 US-ASCII）で変換して日本語を破壊するため、Python へ UTF-8 標準入力を渡すときはパイプを使わず `subprocess.run(..., input=..., encoding="utf-8")` を使う。
- PowerShell 5.1 の `Get-Content` で BOM なし UTF-8 を読むときは `Get-Content -Encoding UTF8` または `[System.IO.File]::ReadAllText($path, [System.Text.UTF8Encoding]::new($false))` を使う。

## 外部コマンド引数の引用符剥離、バッククォート、および GraphQL 変数

- PowerShell 5.1 はネイティブ実行ファイル（`gh.exe`、`python.exe` 等）へ引数を渡す際に `'...'` の内側であっても `"` を剥離する（`gh --jq '... split("\n") ...'` や `python -c '... "utf-8" ...'` が破損する）。
  短いワンライナーは外側 `"`、内側 `'` とし、複雑な `--jq` や `$`、`\`、バッククォートを含む処理は `<Artifact Directory Path>/scratch/` へ `.py` を書いて実行する。
- 二重引用 `"..."` や `@"..."@` は Markdown のバッククォート（`` `n ``、`` `t `` 等）を制御文字へ展開するため、一時ファイル生成には `write_file`、`@'...'@`、または Python を使い、`gh api graphql` の日本語本文も Python の `subprocess.run` と `json.dumps` 経由で渡す。

## Start-Process 引用、.NET 例外展開、および PSModulePath 汚染

- `Start-Process -ArgumentList` へ空白を含むパス（`C:\Program Files\...` 等）を渡すときは、要素内を内側ダブルクォートで囲む。
- `-Command` 実行では `.NET` メソッド例外後も既定では後続文が走り終了コード 0 になるため、冒頭で `$ErrorActionPreference = 'Stop'` を設定し `try/finally` で後処理と失敗終了を両立させる。
- `.NET` メソッド例外は `System.Management.Automation.MethodInvocationException` に包まれるため、原因種別やリトライ判定では `$_.Exception` 単体ではなく `.InnerException` 連鎖を展開して照合する。
- PowerShell 6/7（`pwsh`）配下や混在環境から `powershell.exe`（5.1）を起動すると引き継いだ `PSModulePath` で `Get-Acl` / `Set-Acl` 等のセキュリティモジュール読込が壊れるため、起動直後に PS 6/7 既定パスを除去して `$PSHOME\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1` を明示インポートする。

## バックスラッシュ多段引用と Git Bash の一時ディレクトリ差異

- `\\.\pipe\<name>` や Windows 絶対パスを多段引用コマンドへ埋め込むとバックスラッシュが潰れるため、`<Artifact Directory Path>/scratch/` へ `.ps1` または `.py` ファイルとして保存してから実行する。
- Git Bash では `$TEMP` が `/tmp` 系へ解決され Windows 側の `%TEMP%` と一致しないため、プロセス間で一時ファイルを受け渡すときは `<Artifact Directory Path>/scratch/` やカレントディレクトリ配下の絶対パスを明示する。
