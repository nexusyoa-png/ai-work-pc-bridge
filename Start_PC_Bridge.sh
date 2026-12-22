#!/usr/bin/env bash
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR" || exit 1

echo "========================================================"
echo "  AI Work — Мост ПК (Linux)"
echo "  Файрвол (если включён UFW):"
echo "    sudo ufw allow 8765/tcp && sudo ufw allow 8766/udp && sudo ufw allow 8767/tcp"
echo "========================================================"
echo ""

if ! command -v python3 >/dev/null 2>&1; then
    echo "[Ошибка] Не найден python3."
    echo "Установите зависимости командой:"
    echo "  sudo apt update && sudo apt install -y python3 python3-aiohttp python3-pil python3-cryptography python3-tk xdotool xclip wmctrl scrot"
    exit 1
fi

check_missing_python_deps() {
    MISSING_REQUIRED_APT=()
    if ! python3 -c "import aiohttp" >/dev/null 2>&1; then
        MISSING_REQUIRED_APT+=("python3-aiohttp")
    fi
    if ! python3 -c "import PIL" >/dev/null 2>&1; then
        MISSING_REQUIRED_APT+=("python3-pil")
    fi
}

MISSING_REQUIRED_APT=()
MISSING_OPTIONAL_APT=()

check_missing_python_deps

if ! command -v xdotool >/dev/null 2>&1; then
    MISSING_OPTIONAL_APT+=("xdotool")
fi

if ! command -v xclip >/dev/null 2>&1 && ! command -v xsel >/dev/null 2>&1; then
    MISSING_OPTIONAL_APT+=("xclip")
fi

if ! command -v wmctrl >/dev/null 2>&1; then
    MISSING_OPTIONAL_APT+=("wmctrl")
fi

if ! command -v scrot >/dev/null 2>&1 && ! command -v gnome-screenshot >/dev/null 2>&1; then
    MISSING_OPTIONAL_APT+=("scrot")
fi

if [ "${#MISSING_REQUIRED_APT[@]}" -gt 0 ]; then
    if python3 -m pip --version >/dev/null 2>&1; then
        echo "[Настройка] Не хватает Python-библиотек (${MISSING_REQUIRED_APT[*]}). Пробуем установить через pip..."
        python3 -m pip install --user aiohttp Pillow || true
        check_missing_python_deps
    fi
fi

if [ "${#MISSING_REQUIRED_APT[@]}" -gt 0 ]; then
    ALL_PKGS=("${MISSING_REQUIRED_APT[@]}" "${MISSING_OPTIONAL_APT[@]}")
    echo "[Ошибка] Не хватает обязательных Python-библиотек: ${MISSING_REQUIRED_APT[*]}"
    echo "Установите их командой:"
    echo "  sudo apt update && sudo apt install -y ${ALL_PKGS[*]}"
    echo "Или через pip:"
    echo "  python3 -m pip install --user aiohttp Pillow"
    exit 1
fi

if ! python3 -c "import cryptography" >/dev/null 2>&1; then
    python3 -m pip install --user cryptography >/dev/null 2>&1 || true
    if ! python3 -c "import cryptography" >/dev/null 2>&1; then
        echo "[Подсказка] Для TLS выполните: sudo apt install -y python3-cryptography"
    fi
fi

if [ "${#MISSING_OPTIONAL_APT[@]}" -gt 0 ]; then
    echo "[Подсказка] Для полного управления мышью, окнами, буфером и скриншотами установите:"
    echo "  sudo apt install -y ${MISSING_OPTIONAL_APT[*]}"
    echo ""
fi

HAS_HEADLESS=0
for arg in "$@"; do
    if [ "$arg" = "--headless" ]; then
        HAS_HEADLESS=1
        break
    fi
done

EXTRA_ARGS=()
if [ "$HAS_HEADLESS" -eq 0 ]; then
    if [ -z "${DISPLAY:-}" ] || ! python3 -c "import tkinter" >/dev/null 2>&1; then
        echo "[Инфо] Графическое окно tkinter/DISPLAY недоступно — запуск в консольном режиме (--headless)."
        echo "       Для окна установите: sudo apt install -y python3-tk"
        echo ""
        EXTRA_ARGS+=("--headless")
    fi
fi

echo "Запуск AI Work — Мост ПК..."
exec python3 "$SCRIPT_DIR/pc_bridge_server.py" "${EXTRA_ARGS[@]}" "$@"
