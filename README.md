# ag-unblock

Снятие региональной блокировки Google Antigravity (2.0 Desktop, IDE, CLI) для Linux и Windows 10.
Без локального прокси, без изменения системного DNS самим скриптом.

## Что делает

Два независимых слоя:

1. **Серверный гейт** («User location is not supported», HTTP 400) снимается
   на уровне системы (DNS-подменой на зарубежные фронтенды Google с подлинным
   TLS-сертификатом или через системный VPN). Инструмент сеть не меняет —
   только проверяет текущее состояние в `status` и `verify`.

2. **Клиентский гейт** (`ineligible`) снимается правкой самих клиентов:
   protobuf-поле переименовывается `ineligible` → `inexigible`. Оба литерала
   по 10 байт, поэтому размер бинарника не меняется и смещения не едут.

## Файлы

- `ag-unblock.py` — версия для Linux
- `ag-unblock-win.py` — версия для Windows 10 (автопоиск путей, учёт блокировки запущенных `.exe`, проверка `verify` на stdlib без внешних утилит)

## Команды

Запуск без аргументов (`python3 ag-unblock.py` / `python ag-unblock-win.py`) открывает встроенный GUI (`tkinter` на Linux / `PySide6` на Windows) с кнопками управления и окном **«Настройки»**.

### Linux

```bash
python3 ag-unblock.py                                           # открыть GUI
python3 ag-unblock.py status [--no-dns] [--root <папка>]        # состояние всех целей + DNS
python3 ag-unblock.py apply [--restart] [--root <папка>]        # наложить патчи (с бэкапами)
python3 ag-unblock.py revert [--target X] [--restart]           # откатить всё или выбранные цели
python3 ag-unblock.py auto [--interval 30] [--restart]          # режим автоматического патчинга (алиас: watch)
python3 ag-unblock.py restart [--root <папка>]                  # перезапустить Antigravity / IDE
python3 ag-unblock.py set-root "/opt/antigravity"               # задать корень программы
python3 ag-unblock.py clear-root                                # сбросить корень программы (вернуть автопоиск)
python3 ag-unblock.py add-path "/path/to/folder_or_file"        # добавить доп. папку/файл (paths.txt)
python3 ag-unblock.py verify [--no-dns]                         # сетевая проверка доступности gate-хостов
python3 ag-unblock.py dns [--dns <адрес>]                       # ротация DNS-узлов (алиас: dns-rotate)
python3 ag-unblock.py add-dns "https://dns.example.com/dns-query"  # добавить свой резолвер (resolvers.txt)
```

### Windows 10/11

Для запуска GUI на Windows установите `PySide6`:

```powershell
pip install -r requirements.txt
# или: pip install PySide6
```

Перед `apply` / `revert` закройте Antigravity / Antigravity IDE / `agy.exe`, иначе Windows заблокирует перезапись файлов — либо включите **автоперезапуск** в настройках (или передайте флаг `--restart`), чтобы программа закрывала и запускала Antigravity сама.

```powershell
pythonw ag-unblock-win.py                                          # открыть GUI без окна консоли (сворачивается в трей)
python ag-unblock-win.py status [--no-dns] [--root <папка>]        # состояние всех целей + DNS
python ag-unblock-win.py apply [--no-node] [--restart] [--root <папка>]
python ag-unblock-win.py revert [--target X] [--restart]
python ag-unblock-win.py auto [--interval 30] [--no-node] [--restart]  # режим автоматического патчинга (алиас: watch)
python ag-unblock-win.py restart [--root <папка>]                  # перезапустить Antigravity / IDE
python ag-unblock-win.py set-root "C:\Path\To\Antigravity"         # задать корень программы
python ag-unblock-win.py clear-root                                # сбросить корень программы (вернуть автопоиск)
python ag-unblock-win.py add-path "C:\Extra\Path"                  # добавить доп. папку/файл (paths.txt)
python ag-unblock-win.py verify [--no-dns]
python ag-unblock-win.py dns [--dns <адрес>]                       # ротация DNS-узлов (алиас: dns-rotate)
python ag-unblock-win.py add-dns "1.2.3.4"
```

### Флаги CLI

| Флаг | Команды | Описание |
| --- | --- | --- |
| `--root <папка>` | `status`, `apply`, `revert`, `auto`, `restart` | Временно задать корневую папку программы для рекурсивного поиска целей |
| `--path <путь>` | `status`, `apply`, `revert`, `auto`, `restart` | Добавить дополнительную папку или файл для текущей команды (можно повторять) |
| `--restart` | `apply`, `revert`, `auto` | Автоматически закрыть запущенные процессы Antigravity перед операцией и перезапустить после |
| `--interval <сек>` | `auto` / `watch` | Интервал проверки в секундах (от 5 до 3600, по умолчанию 30 или из `settings.json`) |
| `--no-dns` | `status`, `verify` | Пропустить проверку DNS-подмены (режим VPN / только локальный патч) |
| `--no-node` | `apply`, `auto` *(Windows)* | Пропустить проверку синтаксиса `node --check`, если Node.js не установлен |
| `--target <фильтр>` | `revert` | Выборочный откат файлов, имя или путь которых содержит фильтр (можно повторять) |
| `--dns <адрес>` | `dns` / `dns-rotate` | Временно добавить DoH URL или IP-резолвер к проверке (можно повторять) |

## Функции и настройки (GUI)

Настройки для обеих платформ вынесены в отдельное окно **«Настройки»** и автоматически сохраняются в `settings.json` рядом со скриптом (эти же значения подхватываются и в CLI):

- **Окно «Настройки»**: на главной панели оставлены только основные действия (`Статус`, `Применить`, `Откатить`, `Сеть`, `Подбор DNS`, `Перезапуск`, `Настройки`), а параметры («Без Node.js», «Без DNS», автозапуск с Windows, корень программы, автопатчинг, автоперезапуск, добавление доп. папок и DNS) сгруппированы в диалоге настроек. На Windows окно настроек также доступно из меню системного трея и адаптируется к системной светлой/тёмной теме.
- **Выбор корня программы**: можно указать корневую папку установки Antigravity / Antigravity IDE в **«Настройки»** (кнопка **«Обзор...»**, сброс кнопкой **«Сбросить»**) или через `set-root` / `--root`. Программа рекурсивно сканирует выбранный каталог (пропуская кэши и `node_modules`) и находит `language_server*`, `agy` и `main.js`, сразу показывая количество обнаруженных целей.
- **Режим автоматического патчинга**: периодически проверяет целевые файлы с заданным интервалом (5–3600 сек) и автоматически применяет патч при обнаружении незапатченных файлов (например, сразу после автообновления Antigravity). Включается в **«Настройки»**, в меню трея Windows (с уведомлениями при свёрнутом окне) или CLI-командой `auto` (`watch`).
- **Перезапуск программы**: кнопка **«Перезапуск»** (в главном окне и трее) и команда `restart` останавливают запущенные процессы Antigravity (`language_server`, `agy`, клиент) и заново запускают приложение. При включённой опции **«Автоматически закрывать и перезапускать программу»** (или флаге `--restart`) перезапуск выполняется автоматически вокруг `apply`, `revert` и автопатчинга. Запускаемый файл определяется автоматически (из запущенного процесса или корня программы) либо задаётся вручную в настройках. На Linux при запуске через `sudo` приложение перезапускается с понижением привилегий до исходного пользователя (`SUDO_USER`).

## Что патчится

### Linux (автопоиск по умолчанию)

- `/opt/antigravity-Linux/resources/bin/language_server`
- `~/.gemini/bin/agy`
- `~/.local/bin/agy`
- `/opt/antigravity-ide-Linux/resources/app/out/main.js`

### Windows 10/11 (автопоиск по умолчанию)

- `%USERPROFILE%\.gemini\bin\agy.exe`, `%USERPROFILE%\.local\bin\agy.exe`
- `language_server*.exe` в `%LOCALAPPDATA%\Programs\Antigravity` / `%ProgramFiles%\Antigravity` / `~/.gemini/antigravity/bin`
- `resources\app\out\main.js` в каталогах установки Antigravity / Antigravity IDE

Если задан **корень программы** (`app_root` в настройках или `--root`), поиск `language_server*`, `agy` и `main.js` выполняется рекурсивно от выбранной папки.

IDE и CLI используют один и тот же бэкенд (`language_server`), поэтому отдельного language server у IDE нет.

### Правка IDE (JS)

Обработчик входа `confirmUserForService` заменяется на вариант, который при
любом исходе от сервера доходит до `AUTH_SUCCESS` с `userTier: pro`.

Регулярка и payload адаптированы из Unlocker (confeden/Antigravity, `patch_ide.rs`),
дополнительно добавлено:

- **проверка баланса скобок** перед записью: заменяемый участок оставляет тело
  функции открытым (net +1 по `{}`), значит и замена должна давать net +1,
  иначе весь бандл перестаёт парситься;
- **проверка `node --check`** на временной копии до записи на диск (в Windows можно обойти флагом `--no-node` или в настройках).

При любой неудаче файл не трогается.

## Прочее

- Бэкапы оригиналов сохраняются в `backup/`, имя = `<файл>.<sha1 пути>`.
- Пользовательские настройки сохраняются в `settings.json`, дополнительные папки — в `paths.txt`, пользовательские DNS-резолверы — в `resolvers.txt`.
- Бесплатные DNS-узлы (Comss.one, Xbox-DNS, Malw.link, Cloudflare, Google, Quad9, AdGuard, Control D) встроены для подбора; свои DoH (`https://...`) или UDP (`ip[:порт]`) резолверы можно добавить в **«Настройки»** → **«+ DNS-резолвер»**, командой `add-dns "<адрес>"` (поддерживается формат `Имя | адрес`) или флагом `--dns "<адрес>"`.
- Кнопка **«Подбор DNS»** (или команда `dns` / `dns-rotate`) выполняет ротацию по всем резолверам, проверяет TLS-сертификат Google и ответ gate-хоста (`HTTP 401`) и выбирает самый быстрый рабочий узел.
- **Выборочный откат**: кнопка **«Откатить»** в GUI открывает диалог выбора конкретных файлов, а в CLI можно указать фильтр `--target "<имя_или_путь>"` (один или несколько раз).
- `verify` дополнительно проверяет `oauth2.googleapis.com`, внешний IPv4/IPv6 (утечка IPv6), реальную геолокацию Google (`policies.google.com`) и остатки локального редиректа `127.*`.
- Патч слетает при обновлении Antigravity (приложение перезаписывает бинари).
  Лечится повторным запуском `apply` или включением **режима автоматического патчинга**.
- Замена `https_proxy` → `AG_LS_PROXY` намеренно **не** применяется: бинарь
  должен ходить напрямую через системный DNS/VPN, а не через локальный прокси.
