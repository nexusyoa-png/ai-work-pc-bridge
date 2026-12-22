# AI Work — PC Bridge (Open Source)

[![CI & Release](https://github.com/nexusyoa-png/ai-work-pc-bridge/actions/workflows/ci-and-release.yml/badge.svg)](https://github.com/nexusyoa-png/ai-work-pc-bridge/actions/workflows/ci-and-release.yml)

Открытый исходный код моста управления ПК для приложения **AI Workbench** (**Windows 10 / 11** и **Linux**).

Репозиторий создан специально для полной прозрачности: здесь лежит **весь исполняемый код без обфускации и закрытых бинарников**. Вы можете прочитать каждую строку `pc_bridge_server.py`, прогнать автотесты сами и сверить **SHA-256** файла с тем, который показывает приложение на телефоне.

> Open-source desktop bridge for **AI Workbench** (Windows 10/11 & Linux). Full readable Python source code, automated unit tests, and deterministic GitHub Releases with `SHA256SUMS.txt`.

---

## Быстрая установка / Quick Start

### 1. Скачать готовый архив (рекомендуется)
1. Перейдите в **[Releases (последняя версия)](https://github.com/nexusyoa-png/ai-work-pc-bridge/releases/latest)** и скачайте **`AI-Work-PC-Bridge.zip`** (собран автоматически через GitHub Actions прямо из этого кода).
2. Распакуйте архив в удобную папку.
3. Запустите мост:
   - **Windows 10 / 11:** дважды нажмите **`Start_PC_Bridge.bat`** (скрипт проверит Python 3 и установит зависимости `aiohttp`, `Pillow`, `cryptography`).
   - **Linux:** выполните `chmod +x Start_PC_Bridge.sh && ./Start_PC_Bridge.sh`.
4. В приложении **AI Workbench** на телефоне откройте **Удалённый ПК → Подключить** и введите показанный на ПК код или PIN.

Подробная инструкция на русском (Wi-Fi, Брандмауэр Windows, Linux, Bluetooth): **[README_RU.md](README_RU.md)**.

### 2. Или клонировать исходники напрямую
```bash
git clone https://github.com/nexusyoa-png/ai-work-pc-bridge.git
cd ai-work-pc-bridge
```

---

## Проверка подлинности (SHA-256)

Приложение **AI Workbench** в окне **«Установить программу на ПК»** показывает контрольную сумму встроенного `pc_bridge_server.py`. Сравните её с файлом на ПК, чтобы убедиться, что файлы совпадают **побайтно**:

- Текущая версия моста: **`v3.5.1`**
- `pc_bridge_server.py` SHA-256: `30a68ba9a34ce7cce4e66a52b7ae8014efa795c7d900e60bde7b6e96e4c23888` (короткий код: `30A68BA9A34CE7CC`)

**Проверить локально на Windows (PowerShell):**
```powershell
(Get-FileHash .\pc_bridge_server.py -Algorithm SHA256).Hash.ToLower()
```

**Проверить локально на Linux / macOS:**
```bash
sha256sum -c SHA256SUMS.txt
```

---

## Что внутри репозитория

| Файл | Назначение |
| :--- | :--- |
| `pc_bridge_server.py` | Весь сервер моста (WebSocket/TLS, экран, ввод, окна, файлообмен, изолированный `git worktree`) |
| `Start_PC_Bridge.bat` | Запуск на Windows (автопоиск Python и зависимостей) |
| `Start_PC_Bridge_Admin.bat` | Запуск на Windows с правами администратора (для UAC-окон) |
| `Fix_Windows_Firewall.bat` | Открытие портов `8765/tcp` и `8766/udp` в Брандмауэре Windows |
| `Start_PC_Bridge.sh` | Запуск на Linux (X11 / xdotool / wmctrl / xclip) |
| `README_RU.md` | Полное руководство пользователя на русском |
| `test_pc_bridge.py` | Полный набор модульных и security-тестов моста (200+ проверок) |
| `SHA256SUMS.txt` | Контрольные суммы SHA-256 всех рабочих файлов |

---

## Безопасность / Security

Ключевые принципы описаны в **[SECURITY.md](SECURITY.md)**:
- Нет скрытой телеметрии, аналитики или внешних «стучалок».
- Нет скрытого автозапуска в системе.
- Локальное шифрование **WSS / TLS 1.2+** с проверкой отпечатка сертификата + 6-значный PIN с защитой от перебора.
- Изолированный агент проектов (`ProjectWorktreeManager`) работает только в явно разрешённых вами папках (`--project-root`) и блокирует чтение секретов (`.env`, `id_rsa`, `key.properties` и др.).

---

## Запуск тестов локально

```bash
python3 -m pip install -r requirements-test.txt
python3 -m unittest test_pc_bridge.py
```

## Лицензия

MIT — см. [LICENSE](LICENSE).
