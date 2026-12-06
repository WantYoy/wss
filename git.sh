#!/bin/bash
set -euo pipefail   # 遇错退出 / 未定义变量报错 / 管道失败报错

set -x 

if [ $# -lt 1 ]; then
    echo "用法: \n$0 v1.0.0 \"修复若干bug\"\n$0 \"修复bug\"" >&2
    exit 1
fi
cargo fmt --all
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
git add .
if [ $# -lt 2 ]; then
    git commit -m "$1"
    git push
    exit 0
fi
git commit -m "$2"
git tag "$1" -m "$2"
git push origin
git push origin "$1"
