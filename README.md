# net-dashboard

로컬 네트워크를 스캔해서 기기/포트를 보여주는 도구 모음. `net` 명령의 서브커맨드로 쓴다
(`~/.zshrc`에 등록된 `net()`/`_net_search`/`_net_map`/`_net_trace` 참고).

## 구성

- **`net_dashboard.py`** — 병렬 nmap 스캔 엔진 + `net search`가 띄우는 브라우저 대시보드
  (기본 `localhost:65523`, `net search -p <port>`로 포트 지정). 여러 네트워크 인터페이스를
  자동 탐지해서 탭으로 보여준다.
- **`net_map.py`** — 서버를 안 띄우고 터미널에서 한 번에 네트워크 구조(게이트웨이/기기별
  포트/배너)를 요약하는 1회성 명령(`net map`).
- **`supervisor.sh`** — `net search`가 백그라운드로 띄우는 감시 프로세스. 대시보드가
  죽거나 네트워크(모든 인터페이스의 IP 구성)가 바뀌면 자동 재시작한다.

## 사용법

```sh
net search              # 브라우저 대시보드, http://localhost:65523
net search -p 8080      # 다른 포트로
net search stop         # 감시 프로세스 중지
net map                 # 터미널에서 1회성 네트워크 구조 요약
net map 192.168.1.0/24  # 특정 대역만
net trace <host>        # traceroute
net trace <host> --live # tcpdump로 실시간 트래픽 확인(관리자 권한 필요)
```

## 설치

이 저장소의 3개 파일(`net_dashboard.py`, `net_map.py`, `supervisor.sh`)을 `~/net-dashboard/`에
두고, `~/.zshrc`에 `net()` 계열 함수를 등록해야 완전히 동작한다(이 저장소엔 스캔 엔진만 있고
zsh 진입점 함수는 별도 dotfiles에 있음 — 필요하면 요청 시 별도로 정리).

## 의존성

- `nmap` (병렬 포트 스캔용)
- Python 3
- macOS 기준으로 작성됨(`ifconfig`, `route -n get default`, `scutil --dns` 등 macOS 명령 사용)
