[Console]::InputEncoding  = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding           = [System.Text.Encoding]::UTF8

#Requires -Version 5.1
Set-StrictMode -Version Latest          # 对应 set -u（访问未定义变量报错）
$ErrorActionPreference = "Stop"         # 对应 set -e（PowerShell 命令出错即终止）

if ($args.Count -lt 1) {
    $scriptName = if ($MyInvocation.MyCommand) { $MyInvocation.MyCommand.Name } else { "script.ps1" }
    [Console]::Error.WriteLine("用法:")
    [Console]::Error.WriteLine("$scriptName v1.0.0 `"修复若干bug`"")
    [Console]::Error.WriteLine("$scriptName `"修复bug`"")
    exit 1
}
# 封装外部命令执行：实现类似 set -x 的打印效果，并检查退出码（PS 不会默认因外部命令非 0 退出码而中止）
function Invoke-Cmd {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Exe,
        [string[]]$CmdArgs = @()
    )
    Write-Host "+ $Exe $($CmdArgs -join ' ')"
    $global:LASTEXITCODE = 0
    & $Exe @CmdArgs
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

Invoke-Cmd "cargo" @("fmt", "--all")
# Invoke-Cmd "cargo" @("clippy", "--locked", "--all-targets", "--", "-D", "warnings")
# Invoke-Cmd "cargo" @("test", "--locked")
Invoke-Cmd "git" @("add", ".")

if ($args.Count -lt 2) {
    Invoke-Cmd "git" @("commit", "-m", $args[0])
    Invoke-Cmd "git" @("push")
    exit 0
}

Invoke-Cmd "git" @("commit", "-m", $args[1])
Invoke-Cmd "git" @("tag", $args[0], "-m", $args[1])
Invoke-Cmd "git" @("push", "origin")
Invoke-Cmd "git" @("push", "origin", $args[0])