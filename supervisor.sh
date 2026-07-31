#!/usr/bin/env bash
# net_dashboard.py를 감시하는 슈퍼바이저. `netsearch` 커맨드(~/.zshrc)로 수동 실행한다.
# 사용법: supervisor.sh [포트]  (기본 65523)
# - 프로세스가 죽으면(원인 불문) 재시작
# - 이 맥의 네트워크(en0 IP)가 바뀌면(Wi-Fi 전환 등) 재시작해서 새 대역을 다시 탐지하게 함

cd "$(dirname "$0")"
PORT="${1:-65523}"
LOG="dashboard.${PORT}.log"
PIDFILE="supervisor.${PORT}.pid"

echo $$ > "$PIDFILE"

pid=""
last_state=""
initialized=0

# 이 포트를 이미 점유 중인 이전 실행 잔재가 있으면 정리.
# kill -9 직후 바로 bind를 시도하면 커널이 포트를 아직 안 반납했을 수 있는 이론적
# 레이스 컨디션이 있어서, 실제로 비워질 때까지 최대 3초(0.2초 간격) polling한다.
old=$(lsof -ti tcp:"$PORT" 2>/dev/null)
if [ -n "$old" ]; then
  kill -9 $old 2>/dev/null
  for _ in $(seq 1 15); do
    [ -z "$(lsof -ti tcp:"$PORT" 2>/dev/null)" ] && break
    sleep 0.2
  done
fi

start_dashboard() {
  python3 net_dashboard.py "$PORT" >> "$LOG" 2>&1 &
  pid=$!
  echo "$(date '+%F %T') 대시보드 시작 (pid=$pid, port=$PORT)" >> "$LOG"
}

# en0 하나만 보면 안 됨 — net_dashboard.py의 detect_ranges()는 모든 인터페이스
# (en0~en7, utun VPN 등)를 훑어서 대역을 잡는데, 여기서 en0만 감시하면 다른
# 인터페이스에서 네트워크가 바뀌었을 때(예: 이더넷/다른 어댑터가 활성, VPN 연결)
# 재시작 트리거가 아예 안 걸리는 사각지대가 있었다(2026-07-30 코드 리뷰로 발견).
# 그래서 루프백 제외 전체 inet 주소 목록을 한 번에 비교해서 "뭔가 바뀌었는지"를 본다.
get_network_state() {
  ifconfig 2>/dev/null | grep "inet " | grep -v "127.0.0.1" | awk '{print $2, $4}' | sort
}

cleanup() {
  echo "$(date '+%F %T') 슈퍼바이저 종료, 대시보드도 정리" >> "$LOG"
  [ -n "$pid" ] && kill "$pid" 2>/dev/null
  rm -f "$PIDFILE"
  exit 0
}
trap cleanup TERM INT

start_dashboard

while true; do
  sleep 5

  cur_state=$(get_network_state)
  # cur_state가 빈 값(네트워크 일시 단절/전환 중)인 순간은 무시한다 — last_state를 빈 값으로
  # 덮어써버리면, 그 다음 실제 상태로 복귀했을 때 "이전 상태가 빈 값이라 변경 아님"으로
  # 오판해서 재시작을 놓치는 버그가 있었다(2026-07-30 실측: Wi-Fi 전환 중 IP가 잠깐
  # 비었다가 새 대역으로 붙었는데 재시작이 안 된 것을 발견).
  if [ -n "$cur_state" ]; then
    if [ "$initialized" -eq 1 ] && [ "$cur_state" != "$last_state" ]; then
      echo "$(date '+%F %T') 네트워크 변경 감지, 재시작" >> "$LOG"
      kill "$pid" 2>/dev/null
      wait "$pid" 2>/dev/null
      start_dashboard
    fi
    last_state="$cur_state"
    initialized=1
  fi

  if ! kill -0 "$pid" 2>/dev/null; then
    echo "$(date '+%F %T') 대시보드 프로세스 죽음 감지, 재시작" >> "$LOG"
    start_dashboard
  fi
done
