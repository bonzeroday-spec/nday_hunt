#!/usr/bin/env bash
# nday-hunt 本地数据清理（可选）
# 用法：
#   bash scripts/uninstall.sh                # 只打印说明
#   bash scripts/uninstall.sh --purge-data   # 删除 ~/.nday-hunt（数据库与本地配置）
#   bash scripts/uninstall.sh --purge-runs   # 删除 ./runs/nday-hunt（本次运行的产物）
set -euo pipefail

HOME_DIR="${NDAY_HUNT_HOME:-$HOME/.nday-hunt}"
RUNS_DIR="$(pwd)/runs/nday-hunt"
DO_DATA=0
DO_RUNS=0

for arg in "$@"; do
  case "$arg" in
    --purge-data) DO_DATA=1 ;;
    --purge-runs) DO_RUNS=1 ;;
    -h|--help)
      sed -n '2,8p' "$0"
      exit 0
      ;;
    *) echo "unknown arg: $arg" >&2; exit 2 ;;
  esac
done

if [ "$DO_DATA" = "1" ]; then
  # 防呆：拒绝删除根目录 / 家目录 / 空值
  if [ -z "$HOME_DIR" ] || [ "$HOME_DIR" = "/" ] || [ "$HOME_DIR" = "$HOME" ]; then
    echo "refuse: unsafe NDAY_HUNT_HOME=$HOME_DIR" >&2
    exit 1
  fi
  rm -rf -- "$HOME_DIR"
  echo "removed $HOME_DIR"
fi
if [ "$DO_RUNS" = "1" ]; then
  rm -rf "$RUNS_DIR"
  echo "removed $RUNS_DIR"
fi
if [ "$DO_DATA" = "0" ] && [ "$DO_RUNS" = "0" ]; then
  echo "保留本地数据：$HOME_DIR"
  echo "保留运行产物：$RUNS_DIR"
  echo "要删除请加 --purge-data / --purge-runs"
fi
