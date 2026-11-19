# AgentGate Inspector sandbox imgesi (Faz 2a).
# Derleme: docker build -t agentgate-sandbox:latest docker/
#
# Bilinçli seçimler (ayrıntı: ARCHITECTURE.md §5.2 ve §5.4 karar kaydı):
# - python:3.12-alpine: küçük taban; test hedefleri Python tabanlı MCP sunucuları.
# - strace: syscall sensörü (openat/open/creat/connect/bind/execve) konteyner
#   İÇİNDE çalışır; macOS Docker Desktop'ta host tarafında ptrace imkânsızdır.
# - PYTHONDONTWRITEBYTECODE: salt-okunur kök dosya sisteminde __pycache__
#   yazma denemelerinin (fs.write gürültüsü) önüne geçer.
# - WORKDIR /server: göreli yol içeren syscall'lar bu dizine göre çözülür
#   (inspector/sensors.py SERVER_CWD sabitiyle aynı değeri kullanır).
FROM python:3.12-alpine
RUN apk add --no-cache strace
WORKDIR /server
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
