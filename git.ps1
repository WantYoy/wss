#!/usr/bin/env pwsh
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'                    # 类似 set -e（用于 cmdlet）
$PSNativeCommandUseErrorActionPreference = $true   # PowerShell 7.3+：外部命令非零退出码即报错（类似 set -e 对原生命令）
# Set-PSDebug -Trace 1                               # 类似 set -x（调试跟踪，正式使用可注释掉）

if ($args.Count -lt 1) {
    $name = $MyInvocation.MyCommand.Name
    [Console]::Error.WriteLine(
        "用法:`n  $name v1.0.0 `"修复若干bug`"`n  $name `"修复bug`""
    )
    exit 1
}

# 顺序执行，任一失败则退出（与 set -e 行为一致）
cargo fmt --all
# cargo clippy --locked --all-targets -- -D warnings
# cargo test --locked
git add .

if ($args.Count -lt 2) {
    git commit -m $args[0]
    git push
    exit 0
}

git commit -m $args[1]
git tag $args[0] -m $args[1]
git push origin
git push origin $args[0]